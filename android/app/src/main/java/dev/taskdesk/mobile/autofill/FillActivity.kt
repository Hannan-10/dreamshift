package dev.taskdesk.mobile.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PasswordCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.provider.PendingIntentHandler
import dev.taskdesk.mobile.R
import dev.taskdesk.mobile.I18n
import dev.taskdesk.mobile.secure.Auth
import dev.taskdesk.mobile.tr
import dev.taskdesk.mobile.secure.Cancelled
import dev.taskdesk.mobile.ui.LocalPalette
import dev.taskdesk.mobile.ui.SkeletonRows
import dev.taskdesk.mobile.ui.DreamshiftTheme
import dev.taskdesk.mobile.vault.Passwords
import dev.taskdesk.mobile.vault.PwMatch
import dev.taskdesk.mobile.vault.PwRef
import dev.taskdesk.mobile.vault.Totp
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import dev.taskdesk.mobile.ui.Badge
import dev.taskdesk.mobile.ui.BadgeSize
import dev.taskdesk.mobile.ui.BadgeTone
import dev.taskdesk.mobile.ui.IconSize
import dev.taskdesk.mobile.ui.LineIcons
import dev.taskdesk.mobile.ui.PwItemAvatar
import dev.taskdesk.mobile.ui.PwOtpRing
import dev.taskdesk.mobile.ui.pwStarColor
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The one screen behind every fill from Dreamshift's vaults in another app (docs/passwords.md, "On the phone"): the
 * autofill service's suggestions and the Credential Manager's entries open it, with one login (then it asks for the
 * approval at once) or without (then the person picks one from the list, which names the app or site). A fill asks
 * for the fingerprint, face or screen lock once per sign-in: the vault's key stays in memory for 90 s, and the same
 * login on the same site (the next page of the sign-in) fills without a new prompt in that time (FillMemory). A code
 * page (only one-time code fields) offers only logins with a code and fills just the code.
 */
class FillActivity : ComponentActivity() {
    companion object {
        private const val MODE = "mode"
        private const val VAULT = "vault"
        private const val ITEM = "item"
        private const val PKG = "pkg"
        private const val DOMAIN = "domain"
        private const val TARGET = "target"
        private const val USER = "userIds"
        private const val PASS = "passIds"
        private const val OTP = "otpIds"
        private const val AUTOFILL = "autofill"
        private const val CREDENTIAL = "credential"
        private const val CODE = "codeOnly"
        private const val DEMO = "demo"
        /** The fill's client state (FillResponse.setClientState, AutofillManager.EXTRA_CLIENT_STATE): the login picked. */
        const val STATE_VAULT = "dreamshift.vault"
        const val STATE_ITEM = "dreamshift.item"

        private fun base(ctx: Context, mode: String, pkg: String?, domain: String?, target: String, ref: PwRef?) =
            Intent(ctx, FillActivity::class.java).putExtra(MODE, mode).putExtra(PKG, pkg).putExtra(DOMAIN, domain).putExtra(TARGET, target)
                .apply { ref?.let { putExtra(VAULT, it.vault.slug).putExtra(ITEM, it.item.id) } }

        // The system adds the request (the screen's structure, the credential request) to the intent: it must be mutable.
        private fun pending(ctx: Context, i: Intent, code: Int) =
            PendingIntent.getActivity(ctx, code, i, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

        /** An autofill dataset's authentication: one login (`ref`) or the list (null). */
        fun autofill(ctx: Context, f: Fields, target: String, ref: PwRef?, code: Int): PendingIntent =
            pending(ctx, base(ctx, AUTOFILL, f.pkg, PwMatch.trustedDomain(f.pkg, f.webDomain), target, ref)
                .putParcelableArrayListExtra(USER, ArrayList(f.username)).putParcelableArrayListExtra(PASS, ArrayList(f.password)).putParcelableArrayListExtra(OTP, ArrayList(f.otp))
                .putExtra(CODE, f.codeOnly), 1000 + code)

        /**
         * Demo only (`--es demoFill accounts.google.com [--ez demoFillCode true]` on MainActivity, the store screenshots):
         * the pick screen for a page in Chrome without the autofill framework. It opens only while the demo is the
         * current pairing (onCreate checks again); a pick fills nothing.
         */
        fun demo(ctx: Context, domain: String, code: Boolean): Intent =
            base(ctx, AUTOFILL, "com.android.chrome", domain, domain, null).putExtra(DEMO, true).putExtra(CODE, code)  // i18n-ignore: a package name

        /** A Credential Manager entry (one login) or its action (the list). */
        fun credential(ctx: Context, pkg: String?, target: String, ref: PwRef?, code: Int): PendingIntent =
            pending(ctx, base(ctx, CREDENTIAL, pkg, null, target, ref), 2000 + code)

        /** The name of the app being filled, for the list and the approval. */
        fun appLabel(ctx: Context, pkg: String?): String {
            pkg ?: return tr("this app")
            val pm = ctx.packageManager
            return runCatching {
                val info = if (Build.VERSION.SDK_INT >= 33) pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0)) else @Suppress("DEPRECATION") pm.getApplicationInfo(pkg, 0)  // i18n-ignore: annotation
                pm.getApplicationLabel(info).toString()
            }.getOrNull() ?: pkg
        }

        /** A suggestion in the autofill list (layout/autofill_item.xml): tile, title (+ star), username, caption. */
        fun row(ctx: Context, title: String, user: String, caption: String, favorite: Boolean): RemoteViews = RemoteViews(ctx.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_tile, title.take(1).uppercase())
            setTextViewText(R.id.autofill_title, title)
            setViewVisibility(R.id.autofill_star, if (favorite) android.view.View.VISIBLE else android.view.View.GONE)
            setTextViewText(R.id.autofill_subtitle, user)
            setViewVisibility(R.id.autofill_subtitle, if (user.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE)
            setTextViewText(R.id.autofill_caption, caption)
            setViewVisibility(R.id.autofill_caption, if (caption.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE)
        }
    }

    private val mode get() = intent.getStringExtra(MODE) ?: AUTOFILL
    private val pkg get() = intent.getStringExtra(PKG)
    private val domain get() = intent.getStringExtra(DOMAIN)
    private val target get() = intent.getStringExtra(TARGET) ?: tr("this app")
    /** A code page: only logins with a one-time code, only the code is filled. */
    private val codeOnly get() = intent.getBooleanExtra(CODE, false)
    /** The demo's pick screen (see [demo]); set in onCreate only while the demo is the current pairing. */
    private var demo = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Runs outside MainActivity (autofill, Credential Manager): the language is loaded by DreamshiftApp, this only covers a miss.
        if (I18n.german.isEmpty()) I18n.init(this)
        if (intent.getBooleanExtra(DEMO, false)) {
            if (dev.taskdesk.mobile.Pairing.load(this)?.isDemo != true) { finish(); return }
            demo = true
        }
        // Logins on screen: no screenshots, no recents preview (like the Protected pages). The demo's example data may.
        if (!demo) window.setFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE, android.view.WindowManager.LayoutParams.FLAG_SECURE)
        Auth.attach(this)
        Passwords.load(this)
        val vault = intent.getStringExtra(VAULT)
        val item = intent.getStringExtra(ITEM)
        setContent { DreamshiftTheme { FillScreen(vault, item) } }
    }

    override fun onResume() { super.onResume(); Auth.attach(this) }
    override fun onDestroy() { Auth.detach(this); super.onDestroy() }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() { cancel() }

    private fun cancel() {
        if (mode == CREDENTIAL && Build.VERSION.SDK_INT >= 34) {
            val r = Intent()
            PendingIntentHandler.setGetCredentialException(r, GetCredentialCancellationException("Cancelled."))  // i18n-ignore: to the calling app
            setResult(RESULT_CANCELED, r)
        } else setResult(RESULT_CANCELED)
        finish()
    }

    /**
     * The approval, then the login's fields to the app. A fresh copy of the vaults first when the phone's copy is older
     * than a minute and the server answers (a changed password must not fill the old one). One prompt per sign-in: the
     * same login on the same site inside 90 s of its prompt fills with the key still held (FillMemory).
     */
    private suspend fun fill(slug: String, id: String) {
        if (demo) { finish(); return }
        if (Passwords.cacheAgeMs() >= FillMemory.FRESH_MS) Passwords.api(this)?.let { a -> withTimeoutOrNull(4_000) { runCatching { Passwords.refreshVault(this@FillActivity, a, slug) } } }
        val item = Passwords.item(slug, id) ?: throw IllegalStateException(tr("This login is gone from the vault."))
        val site = FillMemory.siteOf(domain, pkg)
        val held = Passwords.key(slug)?.takeIf { FillMemory.canSkip(FillMemory.last, site, slug, id, FillMemory.now()) }
        val title = PwMatch.displayTitle(item.title, item.urls)
        val key = held ?: Passwords.unlock(listOf(slug), tr("Fill {title}", "title" to title), tr("into {target}", "target" to target), holdMs = FillMemory.HOLD_MS, fill = true)[slug]
        val s = Passwords.secrets(slug, item, key)
        val code = s.otp?.let { runCatching { Totp.code(it) }.getOrNull() }
        val result = Intent()
        if (mode == CREDENTIAL) {
            check(Build.VERSION.SDK_INT >= 34) { tr("Needs Android 14.") }
            if (s.password.isNullOrEmpty()) throw IllegalStateException(tr("{title} has no password.", "title" to title))
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PasswordCredential(s.username?.takeIf { it.isNotEmpty() } ?: item.title, s.password)))
        } else if (codeOnly) {
            if (code == null) throw IllegalStateException(tr("{title} has no one-time code.", "title" to title))
            @Suppress("DEPRECATION")
            val b = Dataset.Builder(row(this, title, s.username.orEmpty(), "", false))
            val otp = ids(OTP).orEmpty()
            otp.zip(Fields.codeValues(otp.size, code)).forEach { (id, v) -> @Suppress("DEPRECATION") b.setValue(id, AutofillValue.forText(v)) }  // i18n-ignore: annotation
            result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, b.build())
        } else {
            if (s.username.isNullOrEmpty() && s.password.isNullOrEmpty()) throw IllegalStateException(tr("{title} has no username or password.", "title" to title))
            @Suppress("DEPRECATION")
            val b = Dataset.Builder(row(this, title, s.username.orEmpty(), "", false))
            var any = false
            fun put(ids: List<AutofillId>?, v: String?) { if (v.isNullOrEmpty()) return; ids.orEmpty().forEach { @Suppress("DEPRECATION") b.setValue(it, AutofillValue.forText(v)); any = true } }  // i18n-ignore: annotation
            put(ids(USER), s.username)
            put(ids(PASS), s.password)
            if (code != null) ids(OTP).orEmpty().let { otp -> otp.zip(Fields.codeValues(otp.size, code)).forEach { (id, v) -> @Suppress("DEPRECATION") b.setValue(id, AutofillValue.forText(v)); any = true } }  // i18n-ignore: annotation
            if (!any) throw IllegalStateException(tr("Nothing of {title} fits these fields.", "title" to title))
            result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, b.build())
        }
        if (mode != CREDENTIAL) result.putExtra(AutofillManager.EXTRA_CLIENT_STATE, Bundle().apply { putString(STATE_VAULT, slug); putString(STATE_ITEM, id) })
        // This sign-in's memory (the next page ranks it first, no new prompt in 90 s), the ranking here and on the server.
        FillMemory.record(site, slug, id, FillMemory.now(), unlocked = held == null)
        Passwords.recordUse(this, slug, id, domain ?: pkg)
        Passwords.sendUsed(this, slug, id)
        // The code also into the clipboard (a code page, or a password page of a login with 2FA), cleared after 90 s.
        if (code != null && (codeOnly || ids(OTP).isNullOrEmpty())) copyCode(code)
        setResult(RESULT_OK, result)
        finish()
    }

    /** A one-time code into the clipboard, marked sensitive, cleared after [FillMemory.CLIP_MS] while it is still there. */
    private fun copyCode(code: String) = runCatching {
        val cm = applicationContext.getSystemService(android.content.ClipboardManager::class.java) ?: return@runCatching
        val clip = android.content.ClipData.newPlainText("One-time code", code)  // i18n-ignore: clip label, not shown
        clip.description.extras = android.os.PersistableBundle().apply { putBoolean(if (Build.VERSION.SDK_INT >= 33) android.content.ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true) }  // i18n-ignore: key
        cm.setPrimaryClip(clip)
        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            // In the background Android hides the clipboard from this app (null): then the code is cleared too, since the
            // person is still in the middle of the sign-in; a clip readable and different is theirs and stays.
            runCatching { val now = cm.primaryClip; if (now == null || now.getItemAt(0)?.text?.toString() == code) cm.clearPrimaryClip() }
        }, FillMemory.CLIP_MS)
    }

    private fun ids(k: String): List<AutofillId>? =
        if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra(k, AutofillId::class.java) else @Suppress("DEPRECATION") intent.getParcelableArrayListExtra(k)  // i18n-ignore: annotation

    @Composable
    private fun FillScreen(vault: String?, item: String?) {
        val p = LocalPalette.current
        val scope = rememberCoroutineScope()
        var busy by remember { mutableStateOf(vault != null) }
        var error by remember { mutableStateOf<String?>(null) }
        var query by remember { mutableStateOf("") }
        val list by Passwords.list.collectAsState()
        val loaded by Passwords.items.collectAsState()
        val open by Passwords.open.collectAsState()
        fun go(slug: String, id: String) {
            busy = true; error = null
            scope.launch {
                try { fill(slug, id) }
                catch (_: Cancelled) { if (vault != null) cancel() else busy = false }
                catch (e: Exception) { error = e.message ?: tr("Failed."); busy = false }
            }
        }
        // Until the server's copy came, an empty list means "still loading", not "no logins".
        var refreshing by remember { mutableStateOf(vault == null || item == null) }
        LaunchedEffect(Unit) {
            if (vault != null && item != null) go(vault, item)
            else if (demo) {
                // The demo's vaults (DemoVaults, keys made in this process); a code page opens them as a sign-in's
                // earlier page would have (no prompt in the demo), so the live codes show.
                dev.taskdesk.mobile.Demo.lists = true
                dev.taskdesk.mobile.Pairing.load(this@FillActivity)?.let { pr -> runCatching { Passwords.refresh(this@FillActivity, dev.taskdesk.mobile.api.Api(pr)) } }
                if (codeOnly) runCatching { Passwords.unlock(Passwords.list.value?.vaults.orEmpty().filter { it.keep != null }.map { it.slug }, "", "", holdMs = FillMemory.HOLD_MS, fill = true) }
            }
            // The list: the newest copy from the server behind the cached one.
            else Passwords.api(this@FillActivity)?.let { a -> runCatching { Passwords.refresh(this@FillActivity, a) } }
            refreshing = false
        }
        val site = remember(domain, pkg) { domain?.let { PwMatch.registrableOrNull(it) ?: it } ?: target }
        val all = remember(list, loaded, pkg, domain) {
            val recent = FillMemory.recent(FillMemory.last, FillMemory.siteOf(domain, pkg), FillMemory.now())
            val got = Passwords.logins(pkg, domain).filter { !codeOnly || "otp" in it.item.has }
            // The login picked on this site a moment ago (the sign-in's earlier page) first.
            FillMemory.first(got, recent?.vault, recent?.item)
        }
        val shown = if (query.isBlank()) all else all.filter { r ->
            dev.taskdesk.mobile.SearchMatch.matches(listOfNotNull(PwMatch.displayTitle(r.item.title, r.item.urls), r.item.title, r.item.user, r.vault.name) + r.item.hosts, query)
        }
        val suggested = if (query.isBlank()) shown.filter { it.score > 0 }.take(20) else emptyList()
        val rest = if (query.isBlank()) shown.filter { r -> suggested.none { it === r } } else shown
        var mismatch by remember { mutableStateOf<PwRef?>(null) }
        mismatch?.let { r ->
            val name = PwMatch.displayTitle(r.item.title, r.item.urls)
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { mismatch = null },
                title = { Text(tr("Fill “{name}” into {target}?", "name" to name, "target" to target)) },
                text = { Text(tr("Always Allow links {target} to this login so it appears above the keyboard next time.", "target" to target)) },
                confirmButton = {
                    TextButton(onClick = {
                        mismatch = null
                        scope.launch { Passwords.linkTarget(this@FillActivity, Passwords.api(this@FillActivity), r.vault.slug, r.item.id, domain, pkg) }
                        go(r.vault.slug, r.item.id)
                    }) { Text(tr("Always Allow")) }
                },
                dismissButton = {
                    Row {
                        TextButton(onClick = { mismatch = null }) { Text(tr("Cancel")) }
                        TextButton(onClick = { mismatch = null; go(r.vault.slug, r.item.id) }) { Text(tr("Allow Once")) }
                    }
                },
            )
        }
        Column(Modifier.fillMaxSize().background(p.bg).safeDrawingPadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Dreamshift", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleLarge)
                    Text(if (codeOnly) tr("Fill a one-time code into {target}", "target" to target) else tr("Fill a login into {target}", "target" to target), style = MaterialTheme.typography.bodyMedium, color = p.inkMuted)
                }
                TextButton(onClick = ::cancel) { Text(tr("Cancel")) }
            }
            error?.let { Text(it, color = p.danger, style = MaterialTheme.typography.bodyMedium) }
            if (busy) { SkeletonRows(2); return@Column }
            if (!Passwords.usable() && !demo) { Text(tr("Open Dreamshift › Settings › Passwords and keys and set up website logins first."), color = p.inkMuted); return@Column }
            OutlinedTextField(query, { query = it }, singleLine = true, label = { Text(tr("Search")) }, modifier = Modifier.fillMaxWidth())
            if (all.isEmpty() && refreshing) SkeletonRows(3)
            else if (all.isEmpty()) Text(if (codeOnly) tr("No Dreamshift login on this phone has a one-time code yet.") else tr("No Dreamshift logins on this phone yet. Open Dreamshift › Settings › Passwords and keys once while your server is reachable."), color = p.inkMuted)
            else if (query.isBlank() && suggested.isEmpty() && target.isNotBlank()) {
                Text(if (codeOnly) tr("No login with a one-time code for {target}. Search all below.", "target" to target) else tr("No saved login for {target}. Search all logins below.", "target" to target), style = MaterialTheme.typography.bodySmall, color = p.inkFaint)
            }
            LazyColumn(Modifier.fillMaxSize()) {
                if (suggested.isNotEmpty()) {
                    item(key = "hdr-suggested") {
                        SectionHead(if (codeOnly) tr("One-time codes for {site}", "site" to site) else tr("Suggestions for {site}", "site" to site), top = 4)
                    }
                    items(suggested, key = { "s:" + it.vault.slug + "/" + it.item.id }) { r ->
                        PickRow(r, codeOnly, r.vault.slug in open, loaded) { go(r.vault.slug, r.item.id) }
                    }
                    if (codeOnly) item(key = "ftr-code") {
                        Text(tr("Tap to fill the code."), style = MaterialTheme.typography.bodySmall, color = p.inkFaint, modifier = Modifier.padding(top = 4.dp, bottom = 4.dp))
                    }
                }
                if (rest.isNotEmpty()) {
                    item(key = "hdr-all") { SectionHead(if (query.isBlank()) tr("All logins") else tr("Found"), top = 8) }
                    items(rest, key = { "a:" + it.vault.slug + "/" + it.item.id }) { r ->
                        PickRow(r, codeOnly, r.vault.slug in open, loaded) {
                            if (r.score <= 0 && (domain != null || pkg != null)) mismatch = r else go(r.vault.slug, r.item.id)
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun SectionHead(text: String, top: Int) =
        Text(text, style = MaterialTheme.typography.labelMedium, color = LocalPalette.current.inkFaint, modifier = Modifier.padding(top = top.dp, bottom = 4.dp))

    /**
     * A login in the list (docs/passwords.md, the picker row of every app): its tile, line 1 the title as
     * PwMatch.displayTitle shows it (a star for a favorite), line 2 the username in the text's own color (cut in the
     * middle), line 3 the site · vault and "2FA" / "Passkey". On a code page the live code and its ring instead of the
     * badges (once the vault is open, else dots).
     */
    @Composable
    private fun PickRow(r: PwRef, code: Boolean, unlocked: Boolean, loaded: Any?, onClick: () -> Unit) {
        val p = LocalPalette.current
        val title = remember(r.item.title, r.item.urls) { PwMatch.displayTitle(r.item.title, r.item.urls) }
        val passkey = remember(r.vault.slug, r.item.id, loaded) { Passwords.hasPasskey(r.vault.slug, r.item) }
        Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            PwItemAvatar(r.item.copy(title = title), 34.dp)
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(title, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                    if (r.item.favorite) Icon(LineIcons.StarFilled, tr("Favorite"), Modifier.size(IconSize.inline), tint = pwStarColor())
                }
                r.item.user?.takeIf { it.isNotEmpty() }?.let { u ->
                    BoxWithConstraints {
                        // Middle truncation by width (about 7.4 dp per character of bodyMedium): the domain stays visible.
                        Text(FillMemory.middle(u, (maxWidth.value / 7.4f).toInt()), style = MaterialTheme.typography.bodyMedium, color = p.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    val cap = FillMemory.caption(r.item, r.vault.name)
                    if (cap.isNotEmpty()) Text(cap, style = MaterialTheme.typography.bodySmall, color = p.inkFaint, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                    if (!code) FillMemory.badges(r.item, passkey).forEach { Badge(it, BadgeTone.outline, size = BadgeSize.sm) }
                }
            }
            if (code) LiveCode(r, unlocked)
        }
    }

    /** A code row's trailing part: the live code and its countdown ring once the vault is open, else dots. */
    @Composable
    private fun LiveCode(r: PwRef, unlocked: Boolean) {
        val p = LocalPalette.current
        val secret = remember(r.vault.slug, r.item.id, unlocked) { if (unlocked) runCatching { Passwords.secrets(r.vault.slug, r.item).otp }.getOrNull() else null }
        var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
        if (secret != null) LaunchedEffect(secret) { while (true) { delay(1000); now = System.currentTimeMillis() } }
        val code = secret?.let { runCatching { Totp.code(it, now) }.getOrNull() }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(code?.chunked(3)?.joinToString(" ") ?: "••• •••", style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace, color = if (code != null) p.ink else p.inkFaint)  // i18n-ignore: code dots
            if (secret != null && code != null) {
                val period = runCatching { Totp.spec(secret).period }.getOrDefault(30)
                PwOtpRing(Totp.secondsLeft(secret, now), period)
            }
        }
    }
}
