import hashlib
import json
import os
import secrets
import time
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Header, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="Шифр Атбаш")
papka = os.path.dirname(os.path.abspath(__file__))
maks_dlina = 10000
maks_osh = 3
vremya_blok = 300
zag_avt = APIKeyHeader(name="Authorization", auto_error=False, description="md5(параметры через | + timestamp + api_key)")


class baza:

    def __init__(self, imya):
        self.put = os.path.join(papka, imya)

    def chitat(self):
        if not os.path.exists(self.put):
            return []
        with open(self.put, "r", encoding="utf-8") as f:
            soderzh = f.read().strip()
        return json.loads(soderzh) if soderzh else []

    def zapis(self, dann):
        with open(self.put, "w", encoding="utf-8") as f:
            json.dump(dann, f, ensure_ascii=False, indent=4)

    @staticmethod
    def sled_id(spisok):
        return max((el["id"] for el in spisok), default=0) + 1


class proverka:

    srok = 300

    def __init__(self, polz_bd, podp_bd):
        self.polz_bd = polz_bd
        self.podp_bd = podp_bd

    @staticmethod
    def sdelat(param, vremya, kluch):
        stroka = "|".join("" if p is None else str(p) for p in param) + vremya + kluch
        return hashlib.md5(stroka.encode()).hexdigest()

    def proverit(self, tok, vremya, param):
        if not tok:
            raise HTTPException(status_code=401, detail="Нет подписи запроса")
        try:
            otpr = int(vremya) / 1000
        except ValueError:
            raise HTTPException(status_code=401, detail="Неверное время запроса")
        seichas = time.time()
        if abs(seichas - otpr) > self.srok:
            raise HTTPException(status_code=401, detail="Подпись просрочена")
        byli = [p for p in self.podp_bd.chitat() if seichas - p["time"] <= self.srok]
        if any(p["sign"] == tok for p in byli):
            raise HTTPException(status_code=401, detail="Этот токен уже использован")
        for polz in self.polz_bd.chitat():
            if self.sdelat(param, vremya, polz["api_key"]) == tok:
                byli.append({"sign": tok, "time": seichas})
                self.podp_bd.zapis(byli)
                return polz
        raise HTTPException(status_code=401, detail="Неверная подпись запроса")


class atbash:
    alfavity = ["абвгдеёжзийклмнопрстуфхцчшщъыьэюя", "abcdefghijklmnopqrstuvwxyz"]

    def zamena(self, tekst):
        rez = ""
        for s in tekst:
            mal = s.lower()
            nov = s
            for alf in self.alfavity:
                if mal in alf:
                    nov = alf[len(alf) - 1 - alf.index(mal)]
                    if s.isupper():
                        nov = nov.upper()
                    break
            rez += nov
        return rez

    def shifr(self, tekst):
        return self.zamena(tekst)

    def rasshifr(self, tekst):
        return self.zamena(tekst)


polz_bd = baza("users.json")
teksty_bd = baza("texts.json")
istor_bd = baza("history.json")
schet_bd = baza("counter.json")
prov = proverka(polz_bd, baza("signs.json"))
atb = atbash()


def hesh(stroka: str) -> str:
    return hashlib.sha256(stroka.encode()).hexdigest()


def zap_istor(polz_id: int, deistv: str, tekst_id=None):
    istor = istor_bd.chitat()
    istor.append({"id": baza.sled_id(istor), "user_id": polz_id, "action": deistv, "text_id": tekst_id, "time": datetime.now().isoformat(timespec="seconds")})
    istor_bd.zapis(istor)


def nov_id(teksty):
    schet = schet_bd.chitat()
    posl = max([schet[0] if schet else 0] + [t["id"] for t in teksty])
    schet_bd.zapis([posl + 1])
    return posl + 1


def prov_tekst(tekst: str):
    if not tekst.strip():
        raise HTTPException(status_code=400, detail="Текст не должен быть пустым")
    if len(tekst) > maks_dlina:
        raise HTTPException(status_code=400, detail="Текст длиннее 10000 символов")


def naiti_tekst(polz_id: int, tekst_id: int):
    for t in teksty_bd.chitat():
        if t["id"] == tekst_id and t["user_id"] == polz_id:
            return t
    raise HTTPException(status_code=404, detail="Текст не найден")


class dannye_reg(BaseModel):
    login: str
    password: str
class dannye_vhod(BaseModel):
    login: str
    password: str


class dannye_parol(BaseModel):
    old_password: str
    new_password: str


class dannye_tekst(BaseModel):
    text: str


class dannye_shifr(BaseModel):
    text: Optional[str] = None
    text_id: Optional[int] = None


@app.post("/register", status_code=201)
def registraciya(zapr: dannye_reg):
    if not zapr.login.strip() or len(zapr.password) < 4:
        raise HTTPException(status_code=400, detail="Логин не должен быть пустым, пароль – от 4 символов")
    vse_polz = polz_bd.chitat()
    if any(p["login"] == zapr.login for p in vse_polz):
        raise HTTPException(status_code=400, detail="Такой логин уже занят")
    polz = {"id": baza.sled_id(vse_polz), "login": zapr.login, "password_hash": hesh(zapr.password), "api_key": secrets.token_hex(16), "fails": 0, "blocked_until": 0}
    vse_polz.append(polz)
    polz_bd.zapis(vse_polz)
    return {"id": polz["id"], "login": polz["login"], "api_key": polz["api_key"]}


@app.post("/login")
def vhod(zapr: dannye_vhod):
    vse_polz = polz_bd.chitat()
    polz = next((p for p in vse_polz if p["login"] == zapr.login), None)
    if polz is None:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    seichas = time.time()
    if polz.get("blocked_until", 0) > seichas:
        raise HTTPException(status_code=403, detail="Учетная запись заблокирована на 5 минут")
    if polz["password_hash"] != hesh(zapr.password):
        polz["fails"] = polz.get("fails", 0) + 1
        if polz["fails"] >= maks_osh:
            polz["fails"] = 0
            polz["blocked_until"] = seichas + vremya_blok
        polz_bd.zapis(vse_polz)
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    polz["fails"] = 0
    polz["api_key"] = secrets.token_hex(16)
    polz_bd.zapis(vse_polz)
    return {"id": polz["id"], "login": polz["login"], "api_key": polz["api_key"]}


@app.patch("/password")
def smena_parolya(zapr: dannye_parol, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Смена пароля """
    polz = prov.proverit(tok, vremya, [zapr.old_password, zapr.new_password])
    if len(zapr.new_password) < 4:
        raise HTTPException(status_code=400, detail="Новый пароль – от 4 символов")
    vse_polz = polz_bd.chitat()
    ya = next(p for p in vse_polz if p["id"] == polz["id"])
    if ya["password_hash"] != hesh(zapr.old_password):
        raise HTTPException(status_code=400, detail="Неверный старый пароль")
    ya["password_hash"] = hesh(zapr.new_password)
    ya["api_key"] = secrets.token_hex(16)
    polz_bd.zapis(vse_polz)
    zap_istor(ya["id"], "Смена пароля")
    return {"detail": "Пароль изменён", "api_key": ya["api_key"]}


@app.post("/texts", status_code=201)
def dobav_tekst(zapr: dannye_tekst, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Добавление текста"""
    polz = prov.proverit(tok, vremya, [zapr.text])
    prov_tekst(zapr.text)
    teksty = teksty_bd.chitat()
    tekst = {"id": nov_id(teksty), "user_id": polz["id"], "text": zapr.text}
    teksty.append(tekst)
    teksty_bd.zapis(teksty)
    zap_istor(polz["id"], "Добавление текста", tekst["id"])
    return tekst


@app.get("/texts")
def vse_teksty(tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Просмотр текстов"""
    polz = prov.proverit(tok, vremya, [])
    zap_istor(polz["id"], "Просмотр всех текстов")
    return [t for t in teksty_bd.chitat() if t["user_id"] == polz["id"]]


@app.get("/texts/{text_id}")
def odin_tekst(text_id: int, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Просмотр текста"""
    polz = prov.proverit(tok, vremya, [text_id])
    tekst = naiti_tekst(polz["id"], text_id)
    zap_istor(polz["id"], "Просмотр текста", text_id)
    return tekst


@app.patch("/texts/{text_id}")
def izmen_tekst(text_id: int, zapr: dannye_tekst, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Изменение текста"""
    polz = prov.proverit(tok, vremya, [text_id, zapr.text])
    prov_tekst(zapr.text)
    naiti_tekst(polz["id"], text_id)
    teksty = teksty_bd.chitat()
    for t in teksty:
        if t["id"] == text_id:
            t["text"] = zapr.text
            tekst = t
    teksty_bd.zapis(teksty)
    zap_istor(polz["id"], "Изменение текста", text_id)
    return tekst


@app.delete("/texts/{text_id}")
def udal_tekst(text_id: int, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Удаление текста"""
    polz = prov.proverit(tok, vremya, [text_id])
    naiti_tekst(polz["id"], text_id)
    teksty_bd.zapis([t for t in teksty_bd.chitat() if t["id"] != text_id])
    zap_istor(polz["id"], "Удаление текста", text_id)
    return {"detail": "Текст удалён"}


def obrabotka(zapr: dannye_shifr, tok, vremya, deistv, funk):
    polz = prov.proverit(tok, vremya, [zapr.text, zapr.text_id])
    if zapr.text_id is not None:
        ishod = naiti_tekst(polz["id"], zapr.text_id)["text"]
    elif zapr.text is not None:
        prov_tekst(zapr.text)
        ishod = zapr.text
    else:
        raise HTTPException(status_code=400, detail="Нужно передать text или text_id")
    zap_istor(polz["id"], deistv, zapr.text_id)
    return {"text_id": zapr.text_id, "text": ishod, "result": funk(ishod)}


@app.post("/encrypt")
def zashifr(zapr: dannye_shifr, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):

    return obrabotka(zapr, tok, vremya, "Шифрование текста", atb.shifr)


@app.post("/decrypt")
def rasshifr(zapr: dannye_shifr, tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    return obrabotka(zapr, tok, vremya, "Расшифрование текста", atb.rasshifr)


@app.get("/history")
def istoriya(tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Просмотр истории"""
    polz = prov.proverit(tok, vremya, [])
    return [h for h in istor_bd.chitat() if h["user_id"] == polz["id"]]


@app.delete("/history")
def udal_istor(tok: str = Security(zag_avt), vremya: str = Header(..., alias="timestamp")):
    """Удаление истории"""
    polz = prov.proverit(tok, vremya, [])
    istor_bd.zapis([h for h in istor_bd.chitat() if h["user_id"] != polz["id"]])
    return {"detail": "История удалена"}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
