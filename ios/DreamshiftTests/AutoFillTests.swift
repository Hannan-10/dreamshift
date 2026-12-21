import XCTest
@testable import Dreamshift

/// What the AutoFill list and the keyboard bar show (PasswordShared.swift, docs/passwords.md "On the phone").
final class AutoFillTests: XCTestCase {
    private func item(_ title: String, urls: [String] = [], hosts: [String] = [], user: String? = nil) -> PwItem {
        var it = PwItem(id: "i1", kind: "login", title: title, urls: urls, hosts: hosts, folder: nil, last4: nil, exp: nil, updatedAt: 0, archived: false, versions: 0, fields: [:])
        it.user = user
        return it
    }

    /// The keyboard bar never offers the bare title: an unknown username reads "<title> · <vault>".
    func testIdentityNamesTheAccountNeverTheBareTitle() {
        var e = PwShared.Entry(host: "accounts.google.com", user: "", record: "personal/i1", title: "Google", vaultName: "Personal", password: true, code: true)
        XCTAssertEqual(e.shown, "Google · Personal")
        XCTAssertEqual(e.codeLabel, "Google · Personal")
        e.user = "sam@example.com"
        XCTAssertEqual(e.shown, "sam@example.com")
        XCTAssertEqual(e.codeLabel, "Google · sam@example.com")
    }

    /// A grant is for a registrable domain: the email page and the password page of one sign-in share it.
    func testGrantSiteIsTheRegistrableDomain() {
        XCTAssertEqual(PwShared.siteKey("accounts.google.com"), "google.com")
        XCTAssertEqual(PwShared.siteKey("https://myaccount.google.com/signin"), "google.com")
        XCTAssertEqual(PwShared.siteKey("www.amazon.co.uk"), "amazon.co.uk")
        XCTAssertEqual(PwShared.siteKey("192.168.1.1"), "192.168.1.1")
    }

    /// The 90 s of a fill grant run on the monotonic clock of one boot: a wall-clock change does not touch them, a
    /// restart or a clock reading before the grant ends it, an older build's grant (no `at`) counts as gone.
    func testGrantWindowIsMonotonic() {
        XCTAssertTrue(PwShared.grantHolds(at: 1000, boot: "b1", now: 1000, nowBoot: "b1"))
        XCTAssertTrue(PwShared.grantHolds(at: 1000, boot: "b1", now: 1089.9, nowBoot: "b1"))
        XCTAssertFalse(PwShared.grantHolds(at: 1000, boot: "b1", now: 1090.1, nowBoot: "b1"))
        XCTAssertFalse(PwShared.grantHolds(at: 1000, boot: "b1", now: 999, nowBoot: "b1"))
        XCTAssertFalse(PwShared.grantHolds(at: 1000, boot: "b1", now: 1010, nowBoot: "b2"))
        XCTAssertFalse(PwShared.grantHolds(at: nil, boot: "b1", now: 1010, nowBoot: "b1"))
        XCTAssertTrue(PwShared.grantHolds(at: 5, boot: nil, now: 50, nowBoot: nil), "no boot id on this system: the monotonic age alone")
        let a = PwShared.monotonicNow(), b = PwShared.monotonicNow()
        XCTAssertGreaterThan(a, 0)
        XCTAssertGreaterThanOrEqual(b, a)
        XCTAssertEqual(PwShared.bootSession(), PwShared.bootSession())
    }

    /// The row's title and site come from the item's addresses (its hosts when it has none).
    func testRowTitleAndSite() {
        XCTAssertEqual(PwShared.displayTitle(item("accounts.google.com", urls: ["https://accounts.google.com/"])), "Google")
        XCTAssertEqual(PwShared.displayTitle(item("accounts.google.com", hosts: ["accounts.google.com"])), "Google")
        XCTAssertEqual(PwShared.displayTitle(item("Google · Work", urls: ["https://accounts.google.com"])), "Google · Work")
        XCTAssertEqual(PwShared.siteLabel(item("x", urls: ["https://accounts.google.com"])), "google.com")
    }

    /// The username known without opening anything: the kept one first, else a free vault's from the server.
    func testKnownUser() {
        let it = item("Google", user: "lee.family@example.com")
        XCTAssertEqual(PwShared.knownUser(it, vault: "v", users: [:]), "lee.family@example.com")
        XCTAssertEqual(PwShared.knownUser(it, vault: "v", users: ["v/i1": "sam@example.com"]), "sam@example.com")
        XCTAssertEqual(PwShared.knownUser(it, vault: "v", users: ["v/i1": ""]), "lee.family@example.com")
        XCTAssertNil(PwShared.knownUser(item("Google", user: ""), vault: "v", users: [:]))
    }

    /// A free vault's `user` from the server decodes; a page without it (an older server) still does.
    func testPageWithAndWithoutUser() throws {
        let json = #"{"person":"p","vaults":[{"slug":"v","name":"V","level":"free","publicKey":"k","items":[{"id":"a","kind":"login","title":"T","urls":[],"hosts":[],"updatedAt":0,"archived":false,"fields":{},"user":"u@example.com"},{"id":"b","kind":"login","title":"T","urls":[],"hosts":[],"updatedAt":0,"archived":false,"fields":{}}]}]}"#
        let page = try JSONDecoder().decode(PwPage.self, from: Data(json.utf8))
        XCTAssertEqual(page.vaults[0].items.map(\.user), ["u@example.com", nil])
    }
}
