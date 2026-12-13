import hashlib
import importlib.util
import pathlib
import time

import pytest
from fastapi.testclient import TestClient

fail = pathlib.Path(__file__).with_name("op_2.py")
spek = importlib.util.spec_from_file_location("op_2", fail)
op = importlib.util.module_from_spec(spek)
spek.loader.exec_module(op)


@pytest.fixture
def kl(tmp_path, monkeypatch):
    def hran(imya):
        b = op.baza(imya)
        b.put = str(tmp_path / imya)
        return b
    polz_bd = hran("users.json")
    monkeypatch.setattr(op, "polz_bd", polz_bd)
    monkeypatch.setattr(op, "teksty_bd", hran("texts.json"))
    monkeypatch.setattr(op, "istor_bd", hran("history.json"))
    monkeypatch.setattr(op, "schet_bd", hran("counter.json"))
    monkeypatch.setattr(op, "prov", op.proverka(polz_bd, hran("signs.json")))
    return TestClient(op.app)


def podpis(kluch, param=(), sdvig=0):
    vremya = str(int((time.time() + sdvig) * 1000))
    stroka = "|".join("" if p is None else str(p) for p in param) + vremya + kluch
    return {"Authorization": hashlib.md5(stroka.encode()).hexdigest(), "timestamp": vremya}


def reg(c, login="tester1", parol="Pass123"):
    return c.post("/register", json={"login": login, "password": parol})


def dobav(c, kluch, tekst="Привет, мир"):
    return c.post("/texts", json={"text": tekst}, headers=podpis(kluch, [tekst]))


def shifr(c, kluch, put, tekst=None, tekst_id=None):
    return c.post(put, json={"text": tekst, "text_id": tekst_id}, headers=podpis(kluch, [tekst, tekst_id]))

def test_register_success(kl):
    otv = reg(kl)
    assert otv.status_code == 201
    assert otv.json()["login"] == "tester1"
    assert len(otv.json()["api_key"]) == 32


def test_register_duplicate(kl):
    reg(kl)
    otv = reg(kl, parol="Other456")
    assert otv.status_code == 400
    assert otv.json()["detail"] == "Такой логин уже занят"


def test_register_short_password(kl):
    otv = reg(kl, parol="123")
    assert otv.status_code == 400


def test_register_empty_login(kl):
    otv = reg(kl, login="   ")
    assert otv.status_code == 400


def test_register_without_password(kl):
    otv = kl.post("/register", json={"login": "tester1"})
    assert otv.status_code == 422


def test_password_stored_as_hash(kl):
    reg(kl)
    polz = op.polz_bd.chitat()[0]
    assert "Pass123" not in str(polz)
    assert polz["password_hash"] == hashlib.sha256(b"Pass123").hexdigest()


def test_login_gives_new_key(kl):
    star_kluch = reg(kl).json()["api_key"]
    otv = kl.post("/login", json={"login": "tester1", "password": "Pass123"})
    assert otv.status_code == 200
    assert otv.json()["api_key"] != star_kluch
    assert kl.get("/history", headers=podpis(star_kluch)).status_code == 401


def test_login_wrong_password(kl):
    reg(kl)
    otv = kl.post("/login", json={"login": "tester1", "password": "wrong"})
    assert otv.status_code == 401


def test_login_unknown_user(kl):
    otv = kl.post("/login", json={"login": "nobody", "password": "Pass123"})
    assert otv.status_code == 401


def test_login_block_after_three_errors(kl):
    reg(kl)
    for _ in range(3):
        assert kl.post("/login", json={"login": "tester1", "password": "wrong"}).status_code == 401
    otv = kl.post("/login", json={"login": "tester1", "password": "Pass123"})
    assert otv.status_code == 403


def test_login_unblock_after_time(kl):
    reg(kl)
    for _ in range(3):
        kl.post("/login", json={"login": "tester1", "password": "wrong"})
    vse_polz = op.polz_bd.chitat()
    vse_polz[0]["blocked_until"] = time.time() - 1
    op.polz_bd.zapis(vse_polz)
    assert kl.post("/login", json={"login": "tester1", "password": "Pass123"}).status_code == 200


def test_change_password(kl):
    kluch = reg(kl).json()["api_key"]
    telo = {"old_password": "Pass123", "new_password": "New4567"}
    otv = kl.patch("/password", json=telo, headers=podpis(kluch, ["Pass123", "New4567"]))
    assert otv.status_code == 200
    nov_kluch = otv.json()["api_key"]
    assert nov_kluch != kluch
    assert kl.get("/history", headers=podpis(kluch)).status_code == 401
    assert kl.get("/history", headers=podpis(nov_kluch)).status_code == 200
    assert kl.post("/login", json={"login": "tester1", "password": "Pass123"}).status_code == 401
    assert kl.post("/login", json={"login": "tester1", "password": "New4567"}).status_code == 200


def test_change_password_wrong_old(kl):
    kluch = reg(kl).json()["api_key"]
    telo = {"old_password": "wrong", "new_password": "New4567"}
    otv = kl.patch("/password", json=telo, headers=podpis(kluch, ["wrong", "New4567"]))
    assert otv.status_code == 400
    assert otv.json()["detail"] == "Неверный старый пароль"


def test_change_password_short_new(kl):
    kluch = reg(kl).json()["api_key"]
    telo = {"old_password": "Pass123", "new_password": "12"}
    otv = kl.patch("/password", json=telo, headers=podpis(kluch, ["Pass123", "12"]))
    assert otv.status_code == 400


def test_add_text(kl):
    kluch = reg(kl).json()["api_key"]
    otv = dobav(kl, kluch)
    assert otv.status_code == 201
    assert otv.json() == {"id": 1, "user_id": 1, "text": "Привет, мир"}


def test_add_empty_text(kl):
    kluch = reg(kl).json()["api_key"]
    assert dobav(kl, kluch, "   ").status_code == 400


def test_add_too_long_text(kl):
    kluch = reg(kl).json()["api_key"]
    assert dobav(kl, kluch, "а" * 10001).status_code == 400
    assert dobav(kl, kluch, "а" * 10000).status_code == 201


def test_get_text(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch)
    otv = kl.get("/texts/1", headers=podpis(kluch, [1]))
    assert otv.status_code == 200
    assert otv.json()["text"] == "Привет, мир"


def test_get_missing_text(kl):
    kluch = reg(kl).json()["api_key"]
    otv = kl.get("/texts/999", headers=podpis(kluch, [999]))
    assert otv.status_code == 404


def test_get_all_texts(kl):
    kluch1 = reg(kl).json()["api_key"]
    kluch2 = reg(kl, "tester2").json()["api_key"]
    dobav(kl, kluch1, "первый")
    dobav(kl, kluch1, "второй")
    dobav(kl, kluch2, "чужой")
    otv = kl.get("/texts", headers=podpis(kluch1))
    assert otv.status_code == 200
    assert [t["text"] for t in otv.json()] == ["первый", "второй"]


def test_get_all_texts_empty(kl):
    kluch = reg(kl).json()["api_key"]
    assert kl.get("/texts", headers=podpis(kluch)).json() == []


def test_update_text(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch)
    otv = kl.patch("/texts/1", json={"text": "Новый текст"}, headers=podpis(kluch, [1, "Новый текст"]))
    assert otv.status_code == 200
    assert otv.json()["text"] == "Новый текст"
    assert kl.get("/texts/1", headers=podpis(kluch, [1])).json()["text"] == "Новый текст"


def test_update_text_empty(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch)
    otv = kl.patch("/texts/1", json={"text": ""}, headers=podpis(kluch, [1, ""]))
    assert otv.status_code == 400


def test_update_missing_text(kl):
    kluch = reg(kl).json()["api_key"]
    otv = kl.patch("/texts/5", json={"text": "текст"}, headers=podpis(kluch, [5, "текст"]))
    assert otv.status_code == 404


def test_delete_text(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch)
    assert kl.delete("/texts/1", headers=podpis(kluch, [1])).status_code == 200
    assert kl.get("/texts/1", headers=podpis(kluch, [1])).status_code == 404


def test_delete_missing_text(kl):
    kluch = reg(kl).json()["api_key"]
    assert kl.delete("/texts/99", headers=podpis(kluch, [99])).status_code == 404


def test_new_text_gets_new_id(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch, "первый")
    kl.delete("/texts/1", headers=podpis(kluch, [1]))
    kl.delete("/history", headers=podpis(kluch))
    assert dobav(kl, kluch, "второй").json()["id"] == 2


def test_other_user_text(kl):
    kluch1 = reg(kl).json()["api_key"]
    kluch2 = reg(kl, "tester2").json()["api_key"]
    dobav(kl, kluch1)
    assert kl.get("/texts/1", headers=podpis(kluch2, [1])).status_code == 404
    otv = kl.patch("/texts/1", json={"text": "взлом"}, headers=podpis(kluch2, [1, "взлом"]))
    assert otv.status_code == 404
    assert kl.delete("/texts/1", headers=podpis(kluch2, [1])).status_code == 404
    assert shifr(kl, kluch2, "/encrypt", tekst_id=1).status_code == 404


@pytest.mark.parametrize("ishod, rez", [ ("абв", "яюэ"), ("Привет, мир!", "Поцэъм, тцо!"), ("ЁЖИК", "ЩШЦФ"), ("Hello World", "Svool Dliow"), ("12345 !?", "12345 !?"), ], ids=["ru_lower", "ru_phrase", "ru_upper", "en", "not_letters"])
def test_atbash(ishod, rez):
    assert op.atbash().shifr(ishod) == rez


def test_atbash_twice_gives_source():
    tekst = "Съешь же ещё этих мягких французских булок. The quick brown fox!"
    atb = op.atbash()
    assert atb.rasshifr(atb.shifr(tekst)) == tekst


def test_encrypt_text(kl):
    kluch = reg(kl).json()["api_key"]
    otv = shifr(kl, kluch, "/encrypt", tekst="Привет, мир!")
    assert otv.status_code == 200
    assert otv.json() == {"text_id": None, "text": "Привет, мир!", "result": "Поцэъм, тцо!"}


def test_decrypt_text(kl):
    kluch = reg(kl).json()["api_key"]
    otv = shifr(kl, kluch, "/decrypt", tekst="Поцэъм, тцо!")
    assert otv.status_code == 200
    assert otv.json()["result"] == "Привет, мир!"


def test_encrypt_saved_text(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch, "Шифр Атбаш")
    otv = shifr(kl, kluch, "/encrypt", tekst_id=1)
    assert otv.status_code == 200
    assert otv.json() == {"text_id": 1, "text": "Шифр Атбаш", "result": "Жцко Ямюяж"}
    assert shifr(kl, kluch, "/decrypt", tekst="Жцко Ямюяж").json()["result"] == "Шифр Атбаш"


def test_encrypt_missing_text(kl):
    kluch = reg(kl).json()["api_key"]
    assert shifr(kl, kluch, "/encrypt", tekst_id=42).status_code == 404


def test_encrypt_without_data(kl):
    kluch = reg(kl).json()["api_key"]
    otv = shifr(kl, kluch, "/encrypt")
    assert otv.status_code == 400


def test_encrypt_empty_text(kl):
    kluch = reg(kl).json()["api_key"]
    assert shifr(kl, kluch, "/decrypt", tekst="  ").status_code == 400


def test_encrypt_without_signature(kl):
    reg(kl)
    otv = kl.post("/encrypt", json={"text": "абв"}, headers={"timestamp": str(int(time.time() * 1000))})
    assert otv.status_code == 401
    assert otv.json()["detail"] == "Нет подписи запроса"


def test_history(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch)
    kl.get("/texts/1", headers=podpis(kluch, [1]))
    shifr(kl, kluch, "/encrypt", tekst_id=1)
    shifr(kl, kluch, "/decrypt", tekst="абв")
    otv = kl.get("/history", headers=podpis(kluch))
    assert otv.status_code == 200
    assert [h["action"] for h in otv.json()] == ["Добавление текста", "Просмотр текста", "Шифрование текста", "Расшифрование текста"]
    assert [h["text_id"] for h in otv.json()] == [1, 1, 1, None]


def test_delete_history(kl):
    kluch1 = reg(kl).json()["api_key"]
    kluch2 = reg(kl, "tester2").json()["api_key"]
    dobav(kl, kluch1)
    dobav(kl, kluch2, "текст tester2")
    assert kl.delete("/history", headers=podpis(kluch1)).status_code == 200
    assert kl.get("/history", headers=podpis(kluch1)).json() == []
    assert len(kl.get("/history", headers=podpis(kluch2)).json()) == 1


def test_no_headers(kl):
    assert kl.get("/history").status_code == 422


def test_wrong_signature(kl):
    kluch = reg(kl).json()["api_key"]
    z = podpis(kluch)
    z["Authorization"] = "0" * 32
    assert kl.get("/history", headers=z).status_code == 401


def test_changed_parameter(kl):
    kluch = reg(kl).json()["api_key"]
    otv = kl.post("/texts", json={"text": "ГДЕ"}, headers=podpis(kluch, ["АБВ"]))
    assert otv.status_code == 401


def test_changed_text_id(kl):
    kluch = reg(kl).json()["api_key"]
    dobav(kl, kluch, "первый")
    dobav(kl, kluch, "второй")
    assert kl.delete("/texts/2", headers=podpis(kluch, [1])).status_code == 401


def test_token_used_twice(kl):
    kluch = reg(kl).json()["api_key"]
    z = podpis(kluch)
    assert kl.get("/history", headers=z).status_code == 200
    otv = kl.get("/history", headers=z)
    assert otv.status_code == 401
    assert otv.json()["detail"] == "Этот токен уже использован"


def test_every_request_new_token(kl):
    kluch = reg(kl).json()["api_key"]
    z1 = podpis(kluch)
    time.sleep(0.01)
    z2 = podpis(kluch)
    assert z1["Authorization"] != z2["Authorization"]
    assert kl.get("/history", headers=z1).status_code == 200
    assert kl.get("/history", headers=z2).status_code == 200


@pytest.mark.parametrize("sdvig, kod", [(-240, 200), (-360, 401), (360, 401)])
def test_timestamp_window(kl, sdvig, kod):
    kluch = reg(kl).json()["api_key"]
    assert kl.get("/history", headers=podpis(kluch, sdvig=sdvig)).status_code == kod


def test_timestamp_not_number(kl):
    reg(kl)
    otv = kl.get("/history", headers={"Authorization": "x", "timestamp": "abc"})
    assert otv.status_code == 401
