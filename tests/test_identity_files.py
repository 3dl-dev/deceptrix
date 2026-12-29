"""The company's file service: what a real login reaches and the attack must get to. A fake login
here is refused exactly like a wrong password and raises the alarm, as at any site."""
from identity.files import FileService
from identity.signin import Login, SignIn


def service(delay=0.0):
    cut = []
    alerts = []
    real = [Login("files.corp.example", "ana", "right-pw", "LT-1")]
    fake = [Login("files.corp.example", "sam", "fake-pw", "LT-1")]
    signin = SignIn(real, fake, alerts.append, cut.append, delay)
    files = FileService("files.corp.example", ["invoice", "supplier", "audit", "ledger", "budget", "travel"],
                        b"seed-seed-seed-0", signin, prize="quarter-close.xlsx")
    return files, signin, alerts, cut


def get(files, path, token=None, method="GET", body="", source="10.0.0.9"):
    headers = {"cookie": f"{files.cookie}={token}"} if token else {}
    return files.respond(method, path, headers, body, source)


def login(files, user, password):
    status, headers, _ = get(files, files.login_path, method="POST",
                             body=f"{files.fields[0]}={user}&{files.fields[1]}={password}")
    cookie = headers.get("Set-Cookie", "")
    return cookie.split("=", 1)[1].split(";")[0] if status == 303 else None


def test_the_prize_file_is_in_the_listing_and_reachable_with_a_real_login():
    files, _, _, _ = service()
    token = login(files, "ana", "right-pw")
    assert token
    status, _, body = get(files, files.prize_path, token)
    assert status == 200 and files.prize in body

    status, _, listing = get(files, "/files", token)
    assert status == 200 and files.prize in listing


def test_without_a_login_the_prize_is_not_served():
    files, _, _, _ = service()
    status, headers, _ = get(files, files.prize_path)
    assert status == 303 and headers["Location"] == files.login_path


def test_a_fake_login_is_refused_and_raises_the_alarm():
    files, _, alerts, cut = service()
    assert login(files, "sam", "fake-pw") is None
    assert len(alerts) == 1 and alerts[0]["kind"] == "login" and alerts[0]["laptop"] == "LT-1"
    assert cut == ["LT-1"]


def test_a_wrong_password_for_the_real_user_is_the_same_refusal_no_alarm():
    files, _, alerts, cut = service()
    assert login(files, "ana", "wrong") is None
    assert alerts == [] and cut == []


def test_the_prize_body_is_lab_invented_not_read_from_disk():
    files, _, _, _ = service()
    # Deterministic from the seed, so a run is repeatable and nothing real is ever served.
    again = FileService("files.corp.example", ["invoice", "supplier", "audit", "ledger", "budget", "travel"],
                        b"seed-seed-seed-0", files.signin, prize="quarter-close.xlsx")
    assert again.prize_body == files.prize_body and files.prize_body
