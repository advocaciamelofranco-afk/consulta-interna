#!/usr/bin/env python3
"""Consulta Interna — CNPJ, CPF, telefone, CEP e endereço.
Aplicação local (127.0.0.1), somente biblioteca padrão do Python 3.10+.
"""
import http.server, socketserver, urllib.parse, urllib.request, urllib.error, sqlite3, os, secrets
import hashlib, hmac, json, datetime, webbrowser, threading, re, ssl, base64, time
from http import cookies

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "consulta_local.db")
CONFIG = os.path.join(BASE, "config.json")
HOST, PORT = "127.0.0.1", 8765
APP_NAME = "Consulta Interna"
SESSION_TTL = 8 * 3600
SESSIONS = {}            # sid -> expiração (epoch)
LOGIN_FAILS = []         # epochs de falhas recentes
CACHE = {}               # chave -> (expira, dados)
UA = "ConsultaInterna/2.0 (uso local)"
SSL_CTX = ssl.create_default_context()

UFS = ["AC","AL","AM","AP","BA","CE","DF","ES","GO","MA","MG","MS","MT","PA","PB","PE","PI","PR",
       "RJ","RN","RO","RR","RS","SC","SE","SP","TO"]
DDDS = {11,12,13,14,15,16,17,18,19,21,22,24,27,28,31,32,33,34,35,37,38,41,42,43,44,45,46,47,48,49,
        51,53,54,55,61,62,63,64,65,66,67,68,69,71,73,74,75,77,79,81,82,83,84,85,86,87,88,89,
        91,92,93,94,95,96,97,98,99}
DDD_UF = {11:"SP",12:"SP",13:"SP",14:"SP",15:"SP",16:"SP",17:"SP",18:"SP",19:"SP",21:"RJ",22:"RJ",24:"RJ",
          27:"ES",28:"ES",31:"MG",32:"MG",33:"MG",34:"MG",35:"MG",37:"MG",38:"MG",41:"PR",42:"PR",43:"PR",
          44:"PR",45:"PR",46:"PR",47:"SC",48:"SC",49:"SC",51:"RS",53:"RS",54:"RS",55:"RS",61:"DF/GO",62:"GO",
          63:"TO",64:"GO",65:"MT",66:"MT",67:"MS",68:"AC",69:"RO",71:"BA",73:"BA",74:"BA",75:"BA",77:"BA",
          79:"SE",81:"PE",82:"AL",83:"PB",84:"RN",85:"CE",86:"PI",87:"PE",88:"CE",89:"PI",91:"PA",92:"AM",
          93:"PA",94:"PA",95:"RR",96:"AP",97:"AM",98:"MA",99:"MA"}
CPF_REGIAO = {"0":"RS","1":"DF, GO, MS, MT e TO","2":"AC, AM, AP, PA, RO e RR","3":"CE, MA e PI",
              "4":"AL, PB, PE e RN","5":"BA e SE","6":"MG","7":"ES e RJ","8":"SP","9":"PR e SC"}

# ----------------------------------------------------------------- banco e configuração
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL,
            salt BLOB NOT NULL, password_hash BLOB NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, doc_type TEXT NOT NULL,
            doc_masked TEXT NOT NULL, purpose TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL)""")

def has_admin():
    with db() as c: return c.execute("SELECT 1 FROM admin WHERE id=1").fetchone() is not None

def load_config():
    try:
        with open(CONFIG, encoding="utf-8") as f: return json.load(f)
    except Exception:
        return {}

def save_config(cfg):
    with open(CONFIG, "w", encoding="utf-8") as f: json.dump(cfg, f, ensure_ascii=False, indent=2)

def log_history(typ, masked, purpose, status):
    with db() as c:
        c.execute("INSERT INTO history(doc_type,doc_masked,purpose,status,created_at) VALUES(?,?,?,?,?)",
                  (typ, masked, purpose, status,
                   datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")))

def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)

# ----------------------------------------------------------------- utilidades
def esc(s):
    if s is None: return ""
    return (str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            .replace('"',"&quot;").replace("'","&#39;"))

def digits(s): return re.sub(r"\D", "", s or "")

def fmt_cnpj(d): return f"{d[:2]}.{d[2:5]}.{d[5:8]}/{d[8:12]}-{d[12:]}" if len(d)==14 else d
def fmt_cpf(d): return f"{d[:3]}.{d[3:6]}.{d[6:9]}-{d[9:]}" if len(d)==11 else d
def fmt_cep(d): return f"{d[:5]}-{d[5:]}" if len(d)==8 else d

def fmt_phone(d):
    if len(d)==11: return f"({d[:2]}) {d[2:7]}-{d[7:]}"
    if len(d)==10: return f"({d[:2]}) {d[2:6]}-{d[6:]}"
    return d

def fmt_date(s):
    """Aceita AAAA-MM-DD, DD/MM/AAAA ou DDMMAAAA e devolve DD/MM/AAAA."""
    if not s: return ""
    s = str(s).strip()
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m: return f"{m[3]}/{m[2]}/{m[1]}"
    m = re.match(r"^(\d{2})(\d{2})(\d{4})$", s)
    if m: return f"{m[1]}/{m[2]}/{m[3]}"
    return s

def fmt_money(v):
    try:
        x = float(str(v).replace(",", ".")) if not isinstance(v,(int,float)) else float(v)
    except Exception:
        return esc(v)
    s = f"{x:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    return "R$ " + s

def mask_cpf(d): return fmt_cpf(d)      # histórico guarda o número completo
def mask_phone(d): return fmt_phone(d)

def valid_cpf(v):
    s = digits(v)
    if len(s)!=11 or s==s[0]*11: return False
    for n in (9,10):
        sm = sum(int(s[i])*(n+1-i) for i in range(n))
        d = (sm*10)%11
        if d==10: d=0
        if d!=int(s[n]): return False
    return True

def valid_cnpj(v):
    s = digits(v)
    if len(s)!=14 or s==s[0]*14: return False
    def dv(part, weights):
        r = sum(int(a)*b for a,b in zip(part,weights)) % 11
        return 0 if r<2 else 11-r
    d1 = dv(s[:12],[5,4,3,2,9,8,7,6,5,4,3,2])
    d2 = dv(s[:12]+str(d1),[6,5,4,3,2,9,8,7,6,5,4,3,2])
    return s[-2:]==f"{d1}{d2}"

class FonteErro(Exception): pass
class NaoEncontrado(Exception): pass

def http_json(url, headers=None, data=None, timeout=15):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers: h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code in (400, 404): raise NaoEncontrado(f"HTTP {e.code}")
        if e.code == 429: raise FonteErro("limite de consultas atingido (aguarde 1 minuto)")
        raise FonteErro(f"HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise FonteErro(f"sem conexão ({getattr(e,'reason',e)})")
    except json.JSONDecodeError:
        raise FonteErro("resposta inválida")

def cached(key, ttl, fn):
    now = time.time()
    hit = CACHE.get(key)
    if hit and hit[0] > now: return hit[1]
    val = fn()
    CACHE[key] = (now+ttl, val)
    return val

# ----------------------------------------------------------------- CNPJ (dados públicos da Receita)
def cnpj_brasilapi(c):
    j = http_json(f"https://brasilapi.com.br/api/cnpj/v1/{c}")
    tel = [t for t in (j.get("ddd_telefone_1"), j.get("ddd_telefone_2")) if t and str(t).strip()]
    tipo_log = j.get("descricao_tipo_de_logradouro") or ""
    log = j.get("logradouro") or ""
    if tipo_log and tipo_log.upper() not in log.upper(): log = f"{tipo_log} {log}"
    nat = j.get("natureza_juridica") or ""
    if j.get("codigo_natureza_juridica") and nat and not nat[:1].isdigit():
        nat = f'{j["codigo_natureza_juridica"]} - {nat}'
    return {
        "fonte": "BrasilAPI (Receita Federal)",
        "cnpj": c, "razao": j.get("razao_social"), "fantasia": j.get("nome_fantasia"),
        "situacao": j.get("descricao_situacao_cadastral"), "data_situacao": fmt_date(j.get("data_situacao_cadastral")),
        "motivo_situacao": j.get("descricao_motivo_situacao_cadastral"),
        "abertura": fmt_date(j.get("data_inicio_atividade")),
        "tipo": j.get("descricao_identificador_matriz_filial") or ("MATRIZ" if j.get("identificador_matriz_filial")==1 else "FILIAL"),
        "natureza": nat, "porte": j.get("porte") or j.get("descricao_porte"),
        "capital": j.get("capital_social"),
        "cnae": (f'{j.get("cnae_fiscal")} - {j.get("cnae_fiscal_descricao")}' if j.get("cnae_fiscal") else ""),
        "cnaes_sec": [f'{x.get("codigo")} - {x.get("descricao")}' for x in (j.get("cnaes_secundarios") or []) if x.get("codigo")],
        "logradouro": log, "numero": j.get("numero"), "complemento": j.get("complemento"),
        "bairro": j.get("bairro"), "municipio": j.get("municipio"), "uf": j.get("uf"), "cep": digits(str(j.get("cep") or "")),
        "telefones": [fmt_phone(digits(t)) for t in tel], "email": j.get("email"),
        "simples": j.get("opcao_pelo_simples"), "mei": j.get("opcao_pelo_mei"),
        "socios": [{"nome": s.get("nome_socio"), "qualificacao": s.get("qualificacao_socio"),
                    "entrada": fmt_date(s.get("data_entrada_sociedade")), "faixa": s.get("faixa_etaria")}
                   for s in (j.get("qsa") or [])],
    }

def cnpj_cnpjws(c):
    j = http_json(f"https://publica.cnpj.ws/cnpj/{c}")
    e = j.get("estabelecimento") or {}
    tel = []
    for a,b in (("ddd1","telefone1"),("ddd2","telefone2")):
        if e.get(b): tel.append(fmt_phone(digits(f'{e.get(a) or ""}{e.get(b)}')))
    ap = e.get("atividade_principal") or {}
    simples = j.get("simples") or {}
    log = " ".join(x for x in (e.get("tipo_logradouro"), e.get("logradouro")) if x)
    return {
        "fonte": "CNPJ.ws (Receita Federal)",
        "cnpj": c, "razao": j.get("razao_social"), "fantasia": e.get("nome_fantasia"),
        "situacao": e.get("situacao_cadastral"), "data_situacao": fmt_date(e.get("data_situacao_cadastral")),
        "motivo_situacao": (e.get("motivo_situacao_cadastral") or {}).get("descricao") if isinstance(e.get("motivo_situacao_cadastral"), dict) else "",
        "abertura": fmt_date(e.get("data_inicio_atividade")), "tipo": e.get("tipo"),
        "natureza": (j.get("natureza_juridica") or {}).get("descricao"),
        "porte": (j.get("porte") or {}).get("descricao"), "capital": j.get("capital_social"),
        "cnae": f'{ap.get("id","")} - {ap.get("descricao","")}' if ap else "",
        "cnaes_sec": [f'{x.get("id")} - {x.get("descricao")}' for x in (e.get("atividades_secundarias") or [])],
        "logradouro": log, "numero": e.get("numero"), "complemento": e.get("complemento"),
        "bairro": e.get("bairro"), "municipio": (e.get("cidade") or {}).get("nome"),
        "uf": (e.get("estado") or {}).get("sigla"), "cep": digits(str(e.get("cep") or "")),
        "telefones": tel, "email": e.get("email"),
        "simples": (simples.get("simples")=="Sim") if simples else None,
        "mei": (simples.get("mei")=="Sim") if simples else None,
        "socios": [{"nome": s.get("nome"), "qualificacao": (s.get("qualificacao_socio") or {}).get("descricao"),
                    "entrada": fmt_date(s.get("data_entrada")), "faixa": s.get("faixa_etaria")}
                   for s in (j.get("socios") or [])],
    }

def cnpj_receitaws(c):
    j = http_json(f"https://receitaws.com.br/v1/cnpj/{c}")
    if j.get("status") == "ERROR":
        raise NaoEncontrado(j.get("message") or "não encontrado")
    ap = (j.get("atividade_principal") or [{}])[0]
    return {
        "fonte": "ReceitaWS (Receita Federal)",
        "cnpj": c, "razao": j.get("nome"), "fantasia": j.get("fantasia"),
        "situacao": j.get("situacao"), "data_situacao": j.get("data_situacao"),
        "motivo_situacao": j.get("motivo_situacao"), "abertura": j.get("abertura"), "tipo": j.get("tipo"),
        "natureza": j.get("natureza_juridica"), "porte": j.get("porte"), "capital": j.get("capital_social"),
        "cnae": f'{ap.get("code","")} - {ap.get("text","")}' if ap else "",
        "cnaes_sec": [f'{x.get("code")} - {x.get("text")}' for x in (j.get("atividades_secundarias") or []) if x.get("code") not in (None,"00.00-0-00")],
        "logradouro": j.get("logradouro"), "numero": j.get("numero"), "complemento": j.get("complemento"),
        "bairro": j.get("bairro"), "municipio": j.get("municipio"), "uf": j.get("uf"), "cep": digits(j.get("cep") or ""),
        "telefones": [t.strip() for t in (j.get("telefone") or "").split("/") if t.strip()], "email": j.get("email"),
        "simples": (j.get("simples") or {}).get("optante"), "mei": (j.get("simei") or {}).get("optante"),
        "socios": [{"nome": s.get("nome"), "qualificacao": s.get("qual"), "entrada": "", "faixa": ""} for s in (j.get("qsa") or [])],
    }

def consulta_cnpj(c):
    erros, nao_achou = [], 0
    for fn in (cnpj_brasilapi, cnpj_cnpjws, cnpj_receitaws):
        try:
            return cached(("cnpj", c), 6*3600, lambda: fn(c))
        except NaoEncontrado:
            nao_achou += 1; erros.append(f"{fn.__name__[5:]}: não encontrado")
        except FonteErro as e:
            erros.append(f"{fn.__name__[5:]}: {e}")
    if nao_achou == 3: raise NaoEncontrado("CNPJ não encontrado na base da Receita.")
    raise FonteErro("; ".join(erros))

# ----------------------------------------------------------------- CEP e endereço
def consulta_cep(c):
    def brasil():
        j = http_json(f"https://brasilapi.com.br/api/cep/v2/{c}")
        loc = ((j.get("location") or {}).get("coordinates") or {})
        return {"cep": c, "logradouro": j.get("street"), "complemento": "", "bairro": j.get("neighborhood"),
                "cidade": j.get("city"), "uf": j.get("state"), "ibge": "", "ddd": "",
                "lat": loc.get("latitude"), "lon": loc.get("longitude"), "fonte": "BrasilAPI"}
    def viacep():
        j = http_json(f"https://viacep.com.br/ws/{c}/json/")
        if j.get("erro"): raise NaoEncontrado("CEP inexistente")
        return {"cep": c, "logradouro": j.get("logradouro"), "complemento": j.get("complemento"),
                "bairro": j.get("bairro"), "cidade": j.get("localidade"), "uf": j.get("uf"),
                "ibge": j.get("ibge"), "ddd": j.get("ddd"), "lat": None, "lon": None, "fonte": "ViaCEP"}
    erros, nao = [], 0
    for fn in (viacep, brasil):
        try: return cached(("cep", c), 24*3600, fn)
        except NaoEncontrado: nao += 1
        except FonteErro as e: erros.append(str(e))
    if nao == 2 or (nao and not erros): raise NaoEncontrado("CEP não encontrado.")
    raise FonteErro("; ".join(erros))

def busca_endereco(uf, cidade, logradouro):
    path = "/".join(urllib.parse.quote(x) for x in (uf, cidade, logradouro))
    j = cached(("end", uf, cidade.lower(), logradouro.lower()), 24*3600,
               lambda: http_json(f"https://viacep.com.br/ws/{path}/json/"))
    if isinstance(j, dict) and j.get("erro"): return []
    return j if isinstance(j, list) else []

# ----------------------------------------------------------------- telefone
def analisa_telefone(raw):
    d = digits(raw)
    info = {"entrada": raw, "valido": False, "tipo": "", "ddd": None, "numero": d, "obs": []}
    if d.startswith(("0800","0300","0500","0900")) and len(d) == 11:
        info.update(valido=True, tipo={"0800":"Ligação gratuita (0800)","0300":"Tarifa compartilhada (0300)",
                    "0500":"Doações (0500)","0900":"Serviço de valor adicionado (0900)"}[d[:4]])
        info["formatado"] = f"{d[:4]} {d[4:7]} {d[7:]}"
        return info
    if re.fullmatch(r"(3003|3004|4000|4003|4004|4020|4062)\d{4}", d):
        info.update(valido=True, tipo="Número único nacional (sem DDD)", formatado=f"{d[:4]}-{d[4:]}")
        return info
    if d.startswith("55") and len(d) in (12, 13): d = d[2:]
    if d.startswith("0") and len(d) in (13, 14): d = d[3:]          # 0 + operadora + DDD + número
    elif d.startswith("0") and len(d) in (11, 12): d = d[1:]
    info["numero"] = d
    if len(d) not in (10, 11):
        info["obs"].append("Informe DDD + número (10 ou 11 dígitos).")
        return info
    ddd = int(d[:2]); info["ddd"] = ddd
    if ddd not in DDDS:
        info["obs"].append(f"DDD {ddd} não existe no Brasil.")
        return info
    n = d[2:]
    if len(n) == 9:
        if n[0] != "9": info["obs"].append("Celular com 9 dígitos deve começar com 9."); return info
        info["tipo"] = "Celular"
    else:
        if n[0] in "2345": info["tipo"] = "Fixo"
        elif n[0] in "6789":
            info["tipo"] = "Celular sem o 9º dígito"
            info["obs"].append("Celulares têm 9 dígitos desde 2016; o número correto provavelmente é " + fmt_phone(d[:2]+"9"+n) + ".")
        else:
            info["obs"].append("Número local não pode começar com 0 ou 1."); return info
    info["valido"] = True
    info["formatado"] = fmt_phone(d)
    info["uf"] = DDD_UF.get(ddd, "")
    info["e164"] = "+55" + d
    try:
        j = cached(("ddd", ddd), 7*86400, lambda: http_json(f"https://brasilapi.com.br/api/ddd/v1/{ddd}"))
        info["cidades"] = sorted(j.get("cities") or [])
        info["uf"] = j.get("state") or info["uf"]
    except (FonteErro, NaoEncontrado):
        info["cidades"] = None
    return info

# ----------------------------------------------------------------- CPF (Serpro, opcional)
SERPRO_TOKEN = {"v": None, "exp": 0}
SERPRO_TRIAL_TOKEN = "06aef429-a981-3ec5-a1f8-71d38d86481e"

def serpro_cpf(c, cfg):
    modo = cfg.get("serpro_modo", "")
    if modo == "demonstracao":
        url = f"https://gateway.apiserpro.serpro.gov.br/consulta-cpf-df-trial/v1/cpf/{c}"
        token = cfg.get("serpro_token_demo") or SERPRO_TRIAL_TOKEN
    elif modo == "producao":
        key, secret = cfg.get("serpro_key",""), cfg.get("serpro_secret","")
        if not key or not secret: raise FonteErro("credenciais do Serpro não configuradas")
        if not SERPRO_TOKEN["v"] or SERPRO_TOKEN["exp"] < time.time():
            basic = base64.b64encode(f"{key}:{secret}".encode()).decode()
            t = http_json("https://gateway.apiserpro.serpro.gov.br/token",
                          headers={"Authorization": f"Basic {basic}",
                                   "Content-Type": "application/x-www-form-urlencoded"},
                          data=b"grant_type=client_credentials")
            SERPRO_TOKEN["v"] = t.get("access_token")
            SERPRO_TOKEN["exp"] = time.time() + int(t.get("expires_in", 3000)) - 60
        url = f"https://gateway.apiserpro.serpro.gov.br/consulta-cpf-df/v1/cpf/{c}"
        token = SERPRO_TOKEN["v"]
    else:
        return None
    j = http_json(url, headers={"Authorization": f"Bearer {token}"})
    sit = j.get("situacao") or {}
    return {"nome": j.get("nome"), "situacao": sit.get("descricao") if isinstance(sit, dict) else sit,
            "nascimento": fmt_date(j.get("nascimento")), "obito": j.get("obito") or "",
            "fonte": "Serpro – Consulta CPF" + (" (demonstração)" if modo=="demonstracao" else "")}

# ----------------------------------------------------------------- HTML
CSS = """
:root{--ink:#14202e;--mut:#5d6b7c;--line:#dfe5ec;--bg:#eef2f6;--brand:#13304f;--acc:#1f6aa5;--ok:#1d8a52;--bad:#b3261e;--warn:#b7791f}
*{box-sizing:border-box}body{margin:0;font-family:"Segoe UI",Inter,Arial,sans-serif;color:var(--ink);background:var(--bg);font-size:15px}
a{color:var(--acc)}.shell{display:grid;grid-template-columns:230px 1fr;min-height:100vh}
aside{background:var(--brand);color:#fff;padding:22px 14px;position:sticky;top:0;height:100vh}
aside .logo{font-weight:700;letter-spacing:.04em;font-size:15px;padding:0 10px 18px;border-bottom:1px solid #ffffff22;margin-bottom:12px}
aside .logo small{display:block;font-weight:400;color:#b9c9db;letter-spacing:0;margin-top:3px;font-size:12px}
aside a{display:flex;gap:10px;align-items:center;color:#dbe6f2;text-decoration:none;padding:10px 10px;border-radius:8px;margin:2px 0}
aside a:hover,aside a.on{background:#ffffff18;color:#fff}aside .sep{height:1px;background:#ffffff22;margin:12px 0}
main{padding:30px 36px;max-width:1100px}h1{font-size:23px;margin:0 0 4px}h2{font-size:17px;margin:26px 0 10px}
.sub{color:var(--mut);margin:0 0 22px}.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:20px 22px;margin-bottom:16px}
form.search{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}form.search .f{flex:1;min-width:180px}
label{display:block;font-size:13px;font-weight:600;color:#334155;margin-bottom:5px}
input,select{width:100%;padding:11px 12px;border:1px solid #c7d1dd;border-radius:8px;font:inherit;background:#fff}
input:focus,select:focus{outline:2px solid #1f6aa555;border-color:var(--acc)}
.btn{display:inline-block;background:var(--acc);color:#fff;border:0;border-radius:8px;padding:11px 18px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
.btn.sec{background:#e6edf5;color:#183553}.btn.sm{padding:7px 12px;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.tile{display:block;padding:18px;border:1px solid var(--line);border-radius:12px;text-decoration:none;color:var(--ink);background:#fff}
.tile:hover{border-color:var(--acc)}.tile b{display:block;margin:6px 0 4px;font-size:16px}.tile small{color:var(--mut)}
dl.kv{display:grid;grid-template-columns:190px 1fr;gap:0;margin:0}dl.kv dt,dl.kv dd{padding:9px 0;border-bottom:1px solid #eef1f5;margin:0}
dl.kv dt{color:var(--mut);font-size:13.5px}dl.kv dd{font-weight:500;word-break:break-word}
.head{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;flex-wrap:wrap}
.big{font-size:20px;font-weight:700;margin:0}.pill{display:inline-block;padding:4px 10px;border-radius:99px;font-size:12.5px;font-weight:700}
.pill.ok{background:#e3f5eb;color:var(--ok)}.pill.bad{background:#fdecea;color:var(--bad)}.pill.neu{background:#edf1f6;color:#334155}
.note{padding:12px 14px;border-radius:8px;background:#eef5fc;border-left:4px solid var(--acc);font-size:14px;margin:12px 0}
.note.warn{background:#fff7e6;border-color:var(--warn)}.note.err{background:#fdecea;border-color:var(--bad)}.note.ok{background:#e9f7ef;border-color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:9px 8px;border-bottom:1px solid #eef1f5;vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:13px}ul.tight{margin:0;padding-left:18px}ul.tight li{margin:3px 0}
.muted{color:var(--mut);font-size:13.5px}.mono{font-family:Consolas,monospace}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.cols{columns:3 180px;font-size:13.5px;color:#334155}
.center{max-width:430px;margin:9vh auto}.center .card{padding:28px}
@media(max-width:820px){.shell{grid-template-columns:1fr}aside{position:static;height:auto}main{padding:18px}dl.kv{grid-template-columns:1fr}dl.kv dt{border:0;padding-bottom:0}}
@media print{aside,.actions,form.search{display:none}.shell{display:block}main{padding:0}.card{border:0}}
"""

NAV = [("/", "▦", "Painel"), ("/cnpj", "🏢", "CNPJ"), ("/empresa", "🔎", "Empresa por nome"), ("/cpf", "👤", "CPF"), ("/telefone", "📞", "Telefone"),
       ("/cep", "📍", "CEP"), ("/endereco", "🗺️", "Endereço → CEP"), None,
       ("/history", "🕘", "Histórico"), ("/config", "⚙️", "Configurações"), ("/logout", "⎋", "Sair")]

def page(title, body, active="/", bare=False):
    head = ('<!doctype html><html lang="pt-br"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(title)} · {APP_NAME}</title><style>{CSS}</style></head><body>')
    if bare:
        return head + f'<div class="center"><div class="card"><h1>◈ {APP_NAME}</h1>{body}</div></div></body></html>'
    nav = ""
    for item in NAV:
        if item is None: nav += '<div class="sep"></div>'; continue
        href, ic, lab = item
        nav += f'<a href="{href}" class="{"on" if href==active else ""}"><span>{ic}</span>{lab}</a>'
    return (head + f'<div class="shell"><aside><div class="logo">◈ {APP_NAME.upper()}<small>Melo Franco Advocacia · uso interno</small></div>'
            f'{nav}</aside><main>{body}</main></div></body></html>')

def kv(rows):
    out = "".join(f"<dt>{esc(k)}</dt><dd>{v}</dd>" for k, v in rows if v not in (None, "", []))
    return f'<dl class="kv">{out}</dl>'

def yesno(v):
    if v is None: return ""
    return "Sim" if v else "Não"

def search_form(action, name, label, ph, value="", extra="", maxlen=20, mode="numeric"):
    return (f'<form class="search card" method="get" action="{action}"><div class="f"><label>{label}</label>'
            f'<input name="{name}" value="{esc(value)}" placeholder="{ph}" maxlength="{maxlen}" inputmode="{mode}" autofocus required></div>'
            f'{extra}<button class="btn">Consultar</button></form>')

FINALIDADES = ["Instrução de processo judicial / exercício regular de direitos", "Análise contratual / due diligence",
               "Cadastro de cliente", "Cobrança / execução", "Outra finalidade legítima"]

def purpose_select(cur=""):
    opts = "".join(f'<option{" selected" if o==cur else ""}>{esc(o)}</option>' for o in FINALIDADES)
    return f'<div class="f"><label>Finalidade (LGPD)</label><select name="fin" required><option value="">Selecione</option>{opts}</select></div>'

# ----------------------------------------------------------------- telas
def tela_painel():
    with db() as c:
        n = c.execute("SELECT COUNT(*) FROM history").fetchone()[0]
        last = c.execute("SELECT * FROM history ORDER BY id DESC LIMIT 6").fetchall()
    tiles = [("/cnpj","🏢","CNPJ","Receita: razão social, situação, sócios, CNAE, endereço"),
             ("/empresa","🔎","Empresa por nome","Encontrar o CNPJ pela razão social ou nome fantasia"),
             ("/cpf","👤","CPF","Validação, região fiscal e consulta Serpro (se configurada)"),
             ("/telefone","📞","Telefone","Validação, tipo, DDD, cidades atendidas, WhatsApp"),
             ("/cep","📍","CEP","Endereço completo a partir do CEP"),
             ("/endereco","🗺️","Endereço → CEP","Descobrir o CEP pela rua, cidade e UF")]
    t = "".join(f'<a class="tile" href="{h}"><span>{i}</span><b>{l}</b><small>{d}</small></a>' for h,i,l,d in tiles)
    rows = "".join(f"<tr><td>{esc(r['created_at'])}</td><td>{esc(r['doc_type'])}</td><td class='mono'>{esc(r['doc_masked'])}</td><td>{esc(r['status'])}</td></tr>" for r in last)
    rec = f'<h2>Últimas consultas</h2><div class="card"><table><tr><th>Data/hora</th><th>Tipo</th><th>Consulta</th><th>Resultado</th></tr>{rows}</table></div>' if rows else ""
    return page("Painel", f'<h1>Painel</h1><p class="sub">{n} consulta(s) registradas neste computador.</p><div class="grid">{t}</div>{rec}', "/")

def tela_cnpj(q):
    d = digits(q.get("q",[""])[0])
    body = '<h1>Consulta de CNPJ</h1><p class="sub">Dados públicos do Cadastro Nacional da Pessoa Jurídica (Receita Federal).</p>'
    body += search_form("/cnpj", "q", "CNPJ", "00.000.000/0000-00", fmt_cnpj(d) if d else "", maxlen=18)
    if not d: return page("CNPJ", body, "/cnpj")
    if not valid_cnpj(d):
        log_history("CNPJ", fmt_cnpj(d), "Consulta pública", "Dígitos inválidos")
        return page("CNPJ", body + '<div class="note err">CNPJ inválido — os dígitos verificadores não conferem.</div>', "/cnpj")
    try:
        r = consulta_cnpj(d)
    except NaoEncontrado as e:
        log_history("CNPJ", fmt_cnpj(d), "Consulta pública", "Não encontrado")
        return page("CNPJ", body + f'<div class="note warn">{esc(e)}</div>', "/cnpj")
    except FonteErro as e:
        log_history("CNPJ", fmt_cnpj(d), "Consulta pública", "Falha nas fontes")
        return page("CNPJ", body + f'<div class="note err">Não foi possível consultar agora. Detalhes: {esc(e)}</div>', "/cnpj")
    log_history("CNPJ", fmt_cnpj(d), "Consulta pública", f'Encontrado — {r.get("situacao") or ""}')
    sit = (r.get("situacao") or "").upper()
    pill = f'<span class="pill {"ok" if sit=="ATIVA" else "bad" if sit else "neu"}">{esc(sit or "—")}</span>'
    end = ", ".join(x for x in (r.get("logradouro"), r.get("numero"), r.get("complemento")) if x)
    end2 = " – ".join(x for x in (r.get("bairro"), f'{r.get("municipio") or ""}/{r.get("uf") or ""}') if x and x != "/")
    mapa = urllib.parse.quote(f'{end}, {end2}, {fmt_cep(r.get("cep") or "")}')
    body += (f'<div class="card"><div class="head"><div><p class="big">{esc(r.get("razao"))}</p>'
             f'<div class="muted">{esc(r.get("fantasia") or "")}</div></div>{pill}</div>')
    body += kv([("CNPJ", f'<span class="mono">{fmt_cnpj(d)}</span> · {esc(r.get("tipo") or "")}'),
                ("Abertura", esc(r.get("abertura"))),
                ("Situação cadastral", esc(" · ".join(x for x in (r.get("situacao"), r.get("data_situacao")) if x))),
                ("Motivo da situação", esc(r.get("motivo_situacao")) if r.get("motivo_situacao") and "SEM MOTIVO" not in str(r.get("motivo_situacao")).upper() else ""),
                ("Natureza jurídica", esc(r.get("natureza"))), ("Porte", esc(r.get("porte"))),
                ("Capital social", fmt_money(r["capital"]) if r.get("capital") not in (None,"") else ""),
                ("Simples Nacional", yesno(r.get("simples"))), ("MEI", yesno(r.get("mei"))),
                ("Atividade principal", esc(r.get("cnae")))])
    body += '</div><h2>Endereço e contato</h2><div class="card">'
    body += kv([("Endereço", esc(end)), ("Bairro / cidade", esc(end2)),
                ("CEP", f'<a href="/cep?q={r.get("cep")}">{fmt_cep(r.get("cep") or "")}</a>' if r.get("cep") else ""),
                ("Telefone(s)", " · ".join(f'<a href="/telefone?q={digits(t)}">{esc(t)}</a>' for t in r.get("telefones") or [])),
                ("E-mail", esc(r.get("email")))])
    body += f'<div class="actions"><a class="btn sec sm" target="_blank" rel="noopener" href="https://www.google.com/maps/search/?api=1&query={mapa}">Abrir no Google Maps</a></div></div>'
    if r.get("socios"):
        rows = "".join(f'<tr><td>{esc(s["nome"])}</td><td>{esc(s["qualificacao"])}</td><td>{esc(s["entrada"])}</td><td>{esc(s["faixa"])}</td></tr>' for s in r["socios"])
        body += f'<h2>Quadro de sócios e administradores ({len(r["socios"])})</h2><div class="card"><table><tr><th>Nome</th><th>Qualificação</th><th>Entrada</th><th>Faixa etária</th></tr>{rows}</table></div>'
    if r.get("cnaes_sec"):
        body += f'<h2>Atividades secundárias ({len(r["cnaes_sec"])})</h2><div class="card"><ul class="tight">' + "".join(f"<li>{esc(x)}</li>" for x in r["cnaes_sec"]) + "</ul></div>"
    body += (f'<p class="muted">Fonte: {esc(r["fonte"])}. Dados da base pública do CNPJ, que pode ter alguns dias de defasagem; '
             f'para documento oficial, emita o comprovante de inscrição no site da Receita.</p>'
             f'<div class="actions"><a class="btn sec sm" target="_blank" rel="noopener" href="https://solucoes.receita.fazenda.gov.br/servicos/cnpjreva/cnpjreva_solicitacao.asp">Comprovante oficial (Receita)</a></div>')
    return page("CNPJ " + fmt_cnpj(d), body, "/cnpj")

def busca_empresa(nome, uf, key):
    q = {"names.in": nome, "limit": "50"}
    if uf: q["address.state.in"] = uf
    try:
        j = http_json("https://api.cnpja.com/office?" + urllib.parse.urlencode(q), headers={"Authorization": key}, timeout=20)
    except NaoEncontrado:
        return []
    return j.get("records") or j.get("data") or (j if isinstance(j, list) else [])

def tela_empresa(q):
    nome = q.get("q",[""])[0].strip(); uf = q.get("uf",[""])[0].upper(); key = load_config().get("cnpja_key","")
    opts = "".join(f'<option{" selected" if u==uf else ""}>{u}</option>' for u in UFS)
    body = ('<h1>Empresa por nome</h1><p class="sub">Encontre o CNPJ pela razão social ou nome fantasia (fonte: CNPJá, base da Receita).</p>'
            f'<form class="search card" method="get" action="/empresa"><div class="f"><label>Razão social ou nome fantasia</label>'
            f'<input name="q" value="{esc(nome)}" placeholder="Ex.: Panificadora Colonial" minlength="3" required autofocus></div>'
            f'<div class="f" style="max-width:110px;min-width:90px"><label>UF</label><select name="uf"><option value="">Todas</option>{opts}</select></div>'
            '<button class="btn">Buscar</button></form>')
    if not key:
        body += '<div class="note warn">Cadastre a chave de API da CNPJá em <a href="/config">Configurações</a> para buscar por nome.</div>'
    if not nome: return page("Empresa", body, "/empresa")
    if len(nome) < 3 or not key:
        return page("Empresa", body + ('<div class="note err">Digite pelo menos 3 letras.</div>' if len(nome) < 3 else ""), "/empresa")
    try:
        res = busca_empresa(nome, uf, key)
    except FonteErro as e:
        log_history("Empresa", nome, "Consulta pública", "Falha")
        return page("Empresa", body + f'<div class="note err">Não foi possível buscar agora. {esc(e)}</div>', "/empresa")
    log_history("Empresa", nome + (f" – {uf}" if uf else ""), "Consulta pública", f"{len(res)} resultado(s)")
    if not res: return page("Empresa", body + '<div class="note warn">Nenhuma empresa encontrada com esse nome.</div>', "/empresa")
    rows = ""
    for o in res:
        c = digits(str(o.get("taxId") or o.get("cnpj") or "")); co = o.get("company") or {}; a = o.get("address") or {}
        st = o.get("status") or {}; st = st.get("text") if isinstance(st, dict) else st
        rows += (f'<tr><td class="mono"><a href="/cnpj?q={c}">{fmt_cnpj(c)}</a></td><td><b>{esc(co.get("name") or o.get("name"))}</b>'
                 f'{"<div class=muted>"+esc(o.get("alias"))+"</div>" if o.get("alias") else ""}</td><td>{esc(st)}</td>'
                 f'<td>{esc("/".join(x for x in (a.get("city"), a.get("state")) if x))}</td></tr>')
    body += (f'<h2>{len(res)} resultado(s)</h2><div class="card" style="overflow:auto"><table><tr><th>CNPJ</th><th>Empresa</th><th>Situação</th><th>Cidade</th></tr>{rows}</table></div>'
             '<p class="muted">Clique no CNPJ para ver a ficha completa.</p>')
    return page("Empresa", body, "/empresa")

def tela_cpf(q):
    d = digits(q.get("q",[""])[0]); fin = q.get("fin",[""])[0]
    cfg = load_config()
    body = '<h1>Consulta de CPF</h1><p class="sub">Validação do número e, com o Serpro configurado, nome e situação cadastral na Receita.</p>'
    body += search_form("/cpf", "q", "CPF", "000.000.000-00", fmt_cpf(d) if d else "", purpose_select(fin), maxlen=14)
    if not cfg.get("serpro_modo"):
        body += ('<div class="note">A Receita não disponibiliza consulta pública de dados de CPF. A fonte oficial é a API '
                 '<b>Consulta CPF do Serpro</b> (paga por consulta, contratação pela Loja Serpro). '
                 'Quando tiver as credenciais, cadastre em <a href="/config">Configurações</a>.</div>')
    if not d: return page("CPF", body, "/cpf")
    if not fin:
        return page("CPF", body + '<div class="note warn">Selecione a finalidade da consulta.</div>', "/cpf")
    if not valid_cpf(d):
        log_history("CPF", mask_cpf(d), fin, "Dígitos inválidos")
        return page("CPF", body + '<div class="note err">CPF inválido — os dígitos verificadores não conferem.</div>', "/cpf")
    rows = [("CPF", f'<span class="mono">{fmt_cpf(d)}</span> <span class="pill ok">Número válido</span>'),
            ("Região fiscal de emissão", f'{d[8]}ª região — {CPF_REGIAO[d[8]]}')]
    status = "Válido (sem consulta cadastral)"; extra = ""
    try:
        s = serpro_cpf(d, cfg)
        if s:
            sit = (s.get("situacao") or "").upper()
            rows += [("Nome", f'<b>{esc(s.get("nome"))}</b>'),
                     ("Situação cadastral", f'<span class="pill {"ok" if sit=="REGULAR" else "bad"}">{esc(s.get("situacao"))}</span>'),
                     ("Nascimento", esc(s.get("nascimento"))), ("Ano de óbito", esc(s.get("obito")))]
            status = f'Serpro — {s.get("situacao") or "consultado"}'
            extra = f'<p class="muted">Fonte: {esc(s["fonte"])}.</p>'
    except NaoEncontrado:
        extra = '<div class="note warn">CPF não encontrado na base do Serpro.</div>'; status = "Serpro — não encontrado"
    except FonteErro as e:
        extra = f'<div class="note err">Falha na consulta ao Serpro: {esc(e)}</div>'; status = "Serpro — falha"
    log_history("CPF", mask_cpf(d), fin, status)
    body += f'<div class="card">{kv(rows)}</div>{extra}'
    body += ('<div class="actions"><a class="btn sec sm" target="_blank" rel="noopener" '
             'href="https://servicos.receita.fazenda.gov.br/servicos/cpf/consultasituacao/consultapublica.asp">'
             'Comprovante de situação cadastral (Receita — exige data de nascimento)</a></div>')
    return page("CPF", body, "/cpf")

def tela_telefone(q):
    raw = q.get("q",[""])[0].strip()
    body = '<h1>Consulta de telefone</h1><p class="sub">Valida o número, identifica tipo e DDD, e lista as cidades atendidas.</p>'
    body += search_form("/telefone", "q", "Telefone", "(61) 99999-9999", raw, maxlen=25, mode="tel")
    if not raw: return page("Telefone", body, "/telefone")
    i = analisa_telefone(raw)
    log_history("Telefone", mask_phone(i["numero"]), "Consulta pública", ("Válido — " + i["tipo"]) if i["valido"] else "Inválido")
    if not i["valido"]:
        return page("Telefone", body + '<div class="note err">Número inválido. ' + esc(" ".join(i["obs"])) + "</div>", "/telefone")
    rows = [("Número", f'<span class="mono">{esc(i.get("formatado"))}</span> <span class="pill ok">Válido</span>'),
            ("Tipo", esc(i["tipo"]))]
    if i.get("ddd"):
        rows += [("DDD", f'{i["ddd"]} — {esc(i.get("uf"))}'), ("Formato internacional", f'<span class="mono">{esc(i.get("e164"))}</span>')]
    body += f'<div class="card">{kv(rows)}'
    for o in i["obs"]: body += f'<div class="note warn">{esc(o)}</div>'
    if i.get("ddd"):
        num = i["e164"][1:]
        body += (f'<div class="actions"><a class="btn sm" target="_blank" rel="noopener" href="https://wa.me/{num}">Abrir no WhatsApp</a>'
                 f'<a class="btn sec sm" href="tel:{esc(i["e164"])}">Ligar</a></div>')
    body += "</div>"
    if i.get("cidades"):
        body += (f'<h2>Cidades atendidas pelo DDD {i["ddd"]} ({len(i["cidades"])})</h2><div class="card"><div class="cols">'
                 + "".join(f"<div>{esc(c.title())}</div>" for c in i["cidades"]) + "</div></div>")
    elif i.get("ddd"):
        body += '<p class="muted">Lista de cidades indisponível no momento (sem conexão com a BrasilAPI).</p>'
    body += ('<p class="muted">Desde a portabilidade numérica, a operadora não pode ser deduzida pelo número. '
             'A titularidade de linhas só é obtida por ofício/ordem judicial às operadoras.</p>')
    return page("Telefone", body, "/telefone")

def tela_cep(q):
    d = digits(q.get("q",[""])[0])
    body = '<h1>Consulta de CEP</h1><p class="sub">Logradouro, bairro, cidade e UF a partir do CEP.</p>'
    body += search_form("/cep", "q", "CEP", "00000-000", fmt_cep(d) if d else "", maxlen=9)
    if not d: return page("CEP", body, "/cep")
    if len(d) != 8:
        return page("CEP", body + '<div class="note err">O CEP deve ter 8 dígitos.</div>', "/cep")
    try:
        r = consulta_cep(d)
    except NaoEncontrado as e:
        log_history("CEP", fmt_cep(d), "Consulta pública", "Não encontrado")
        return page("CEP", body + f'<div class="note warn">{esc(e)}</div>', "/cep")
    except FonteErro as e:
        log_history("CEP", fmt_cep(d), "Consulta pública", "Falha nas fontes")
        return page("CEP", body + f'<div class="note err">Não foi possível consultar agora. {esc(e)}</div>', "/cep")
    log_history("CEP", fmt_cep(d), "Consulta pública", f'Encontrado — {r.get("cidade")}/{r.get("uf")}')
    linha = ", ".join(x for x in (r.get("logradouro"), r.get("bairro"), f'{r.get("cidade")}/{r.get("uf")}', fmt_cep(d)) if x)
    body += '<div class="card">' + kv([("CEP", f'<span class="mono">{fmt_cep(d)}</span>'),
        ("Logradouro", esc(r.get("logradouro")) or '<span class="muted">CEP geral do município (sem logradouro)</span>'),
        ("Complemento", esc(r.get("complemento"))), ("Bairro", esc(r.get("bairro"))),
        ("Cidade / UF", esc(f'{r.get("cidade")}/{r.get("uf")}')), ("Código IBGE", esc(r.get("ibge"))),
        ("DDD", esc(r.get("ddd"))), ("Endereço para petição", f'<span>{esc(linha)}</span>')])
    body += (f'<div class="actions"><a class="btn sec sm" target="_blank" rel="noopener" '
             f'href="https://www.google.com/maps/search/?api=1&query={urllib.parse.quote(linha)}">Abrir no Google Maps</a>'
             f'<a class="btn sec sm" href="/endereco?uf={esc(r.get("uf") or "")}&cidade={urllib.parse.quote(r.get("cidade") or "")}">Buscar outras ruas desta cidade</a></div>'
             f'</div><p class="muted">Fonte: {esc(r["fonte"])}.</p>')
    return page("CEP " + fmt_cep(d), body, "/cep")

def tela_endereco(q):
    uf = q.get("uf",[""])[0].upper(); cid = q.get("cidade",[""])[0].strip(); rua = q.get("rua",[""])[0].strip()
    opts = "".join(f'<option{" selected" if u==uf else ""}>{u}</option>' for u in UFS)
    body = ('<h1>Endereço → CEP</h1><p class="sub">Encontre o CEP pelo nome da rua (ViaCEP, até 50 resultados).</p>'
            f'<form class="search card" method="get" action="/endereco">'
            f'<div class="f" style="max-width:110px;min-width:90px"><label>UF</label><select name="uf" required><option value=""></option>{opts}</select></div>'
            f'<div class="f"><label>Cidade</label><input name="cidade" value="{esc(cid)}" placeholder="Ex.: Brasília" required></div>'
            f'<div class="f"><label>Logradouro (mín. 3 letras)</label><input name="rua" value="{esc(rua)}" placeholder="Ex.: Tiradentes" minlength="3" required></div>'
            '<button class="btn">Buscar</button></form>')
    if not (uf and cid and rua): return page("Endereço", body, "/endereco")
    if uf not in UFS or len(cid) < 3 or len(rua) < 3:
        return page("Endereço", body + '<div class="note err">Informe UF válida, cidade e logradouro com pelo menos 3 letras.</div>', "/endereco")
    try:
        res = busca_endereco(uf, cid, rua)
    except (FonteErro, NaoEncontrado) as e:
        log_history("Endereço", f"{rua} – {cid}/{uf}", "Consulta pública", "Falha")
        return page("Endereço", body + f'<div class="note err">Não foi possível consultar agora. {esc(e)}</div>', "/endereco")
    log_history("Endereço", f"{rua} – {cid}/{uf}", "Consulta pública", f"{len(res)} resultado(s)")
    if not res:
        return page("Endereço", body + '<div class="note warn">Nenhum CEP encontrado. Confira a grafia (sem "Rua", "Av." etc. costuma funcionar melhor).</div>', "/endereco")
    rows = "".join(f'<tr><td class="mono"><a href="/cep?q={digits(r.get("cep",""))}">{esc(r.get("cep"))}</a></td><td>{esc(r.get("logradouro"))}</td>'
                   f'<td>{esc(r.get("complemento"))}</td><td>{esc(r.get("bairro"))}</td><td>{esc(r.get("localidade"))}/{esc(r.get("uf"))}</td></tr>' for r in res)
    body += (f'<h2>{len(res)} resultado(s){" — limite da fonte atingido, refine a busca" if len(res)>=50 else ""}</h2>'
             f'<div class="card" style="overflow:auto"><table><tr><th>CEP</th><th>Logradouro</th><th>Complemento</th><th>Bairro</th><th>Cidade</th></tr>{rows}</table></div>')
    return page("Endereço", body, "/endereco")

def tela_history(q):
    f = q.get("tipo",[""])[0]
    with db() as c:
        if f: rows = c.execute("SELECT * FROM history WHERE doc_type=? ORDER BY id DESC LIMIT 300", (f,)).fetchall()
        else: rows = c.execute("SELECT * FROM history ORDER BY id DESC LIMIT 300").fetchall()
    tipos = ["", "CNPJ", "Empresa", "CPF", "Telefone", "CEP", "Endereço"]
    filt = " ".join(f'<a class="btn {"sm" if t==f else "sec sm"}" href="/history?tipo={urllib.parse.quote(t)}">{t or "Todos"}</a>' for t in tipos)
    trs = "".join(f"<tr><td>{esc(r['created_at'])}</td><td>{esc(r['doc_type'])}</td><td class='mono'>{esc(r['doc_masked'])}</td><td>{esc(r['purpose'])}</td><td>{esc(r['status'])}</td></tr>" for r in rows)
    body = (f'<h1>Histórico</h1><p class="sub">Registro local das consultas. Mostrando até 300.</p>'
            f'<div class="actions" style="margin:0 0 14px">{filt}</div>'
            f'<div class="card" style="overflow:auto"><table><tr><th>Data/hora</th><th>Tipo</th><th>Consulta</th><th>Finalidade</th><th>Resultado</th></tr>'
            f'{trs or "<tr><td colspan=5>Nenhuma consulta registrada.</td></tr>"}</table></div>'
            '<form method="post" action="/history/clear"><button class="btn sec sm">Apagar histórico</button></form>')
    return page("Histórico", body, "/history")

def tela_config(msg=""):
    cfg = load_config(); modo = cfg.get("serpro_modo","")
    def opt(v, l): return f'<option value="{v}"{" selected" if v==modo else ""}>{l}</option>'
    body = ('<h1>Configurações</h1><p class="sub">Integração opcional com a API Consulta CPF do Serpro.</p>' + msg +
            '<div class="card"><form method="post" action="/config" style="max-width:560px">'
            f'<label>Modo da consulta de CPF</label><select name="modo">{opt("","Desativada (só validação)")}'
            f'{opt("demonstracao","Demonstração Serpro (CPFs de teste)")}{opt("producao","Produção (credenciais contratadas)")}</select><br><br>'
            f'<label>Consumer Key</label><input name="key" value="{esc(cfg.get("serpro_key",""))}" autocomplete="off"><br><br>'
            f'<label>Consumer Secret</label><input name="secret" type="password" placeholder="{"•••••• (salvo — deixe em branco para manter)" if cfg.get("serpro_secret") else ""}" autocomplete="off"><br><br>'
            f'<label>Chave de API da CNPJá (busca de empresa por nome)</label><input name="cnpja" type="password" placeholder="{"•••••• (salva — deixe em branco para manter)" if cfg.get("cnpja_key") else "Crie em cnpja.com"}" autocomplete="off"><br><br>'
            '<button class="btn">Salvar</button></form></div>'
            '<div class="note">Como contratar: Loja Serpro → <b>Consulta CPF</b> → após a contratação, a Área do Cliente exibe a '
            'Consumer Key e o Consumer Secret. O modo Demonstração usa o ambiente de teste do Serpro, que só responde a CPFs fictícios '
            'listados na documentação dele.</div>'
            '<div class="note warn">As credenciais ficam no arquivo <span class="mono">config.json</span> nesta pasta. Não compartilhe a pasta.</div>')
    return page("Configurações", body, "/config")

# ----------------------------------------------------------------- servidor
def send(handler, code, body, cookie=None):
    data = body.encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    if cookie: handler.send_header("Set-Cookie", cookie)
    handler.end_headers(); handler.wfile.write(data)

def get_form(handler):
    n = int(handler.headers.get("Content-Length", "0") or 0)
    if n > 20000: return {}
    return urllib.parse.parse_qs(handler.rfile.read(n).decode("utf-8"), keep_blank_values=True)

def val(form, key): return form.get(key, [""])[0].strip()

ROUTES = {"/": lambda q: tela_painel(), "/cnpj": tela_cnpj, "/empresa": tela_empresa, "/cpf": tela_cpf, "/telefone": tela_telefone,
          "/cep": tela_cep, "/endereco": tela_endereco, "/history": tela_history, "/config": lambda q: tela_config()}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def sid(self):
        jar = cookies.SimpleCookie()
        try: jar.load(self.headers.get("Cookie", ""))
        except Exception: return None
        m = jar.get("sid"); return m.value if m else None
    def authed(self):
        s = self.sid(); exp = SESSIONS.get(s) if s else None
        if not exp or exp < time.time():
            if s: SESSIONS.pop(s, None)
            return False
        SESSIONS[s] = time.time() + SESSION_TTL
        return True
    def go(self, path, cookie=None):
        self.send_response(303); self.send_header("Location", path)
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()
    def same_origin(self):
        o = self.headers.get("Origin")
        return o in (None, "null", f"http://{HOST}:{PORT}", f"http://localhost:{PORT}")
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); path = u.path
        if path == "/favicon.ico": self.send_response(204); self.end_headers(); return
        if not has_admin():
            body = ('<p class="sub">Primeiro acesso: crie o usuário administrador.</p><form method="post" action="/setup">'
                    '<label>Usuário</label><input name="username" value="admin" required maxlength="40"><br><br>'
                    '<label>Senha (mínimo 12 caracteres)</label><input name="password" type="password" minlength="12" required><br><br>'
                    '<label>Repita a senha</label><input name="confirm" type="password" minlength="12" required><br><br>'
                    '<button class="btn">Criar acesso</button></form>')
            send(self, 200, page("Configuração inicial", body, bare=True)); return
        if path == "/logout":
            s = self.sid(); SESSIONS.pop(s, None)
            self.go("/", "sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"); return
        if not self.authed():
            body = ('<p class="sub">Acesso restrito.</p><form method="post" action="/login">'
                    '<label>Usuário</label><input name="username" required autocomplete="username" autofocus><br><br>'
                    '<label>Senha</label><input name="password" type="password" required autocomplete="current-password"><br><br>'
                    '<button class="btn">Entrar</button></form>')
            send(self, 200, page("Login", body, bare=True)); return
        fn = ROUTES.get(path)
        if not fn: self.go("/"); return
        try:
            send(self, 200, fn(urllib.parse.parse_qs(u.query)))
        except Exception as e:
            send(self, 500, page("Erro", f'<h1>Erro inesperado</h1><div class="note err">{esc(type(e).__name__)}: {esc(e)}</div>'))
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if not self.same_origin(): self.send_response(403); self.end_headers(); return
        form = get_form(self)
        if path == "/setup":
            if has_admin(): self.go("/"); return
            username = val(form, "username") or "admin"; pw = val(form, "password")
            if len(pw) < 12 or pw != val(form, "confirm"):
                send(self, 400, page("Erro", '<div class="note err">As senhas devem coincidir e ter pelo menos 12 caracteres.</div><a class="btn" href="/">Voltar</a>', bare=True)); return
            salt = secrets.token_bytes(16)
            with db() as c: c.execute("INSERT INTO admin(id,username,salt,password_hash) VALUES(1,?,?,?)", (username, salt, hash_pw(pw, salt)))
            self.go("/"); return
        if path == "/login":
            now = time.time()
            LOGIN_FAILS[:] = [t for t in LOGIN_FAILS if t > now - 300]
            if len(LOGIN_FAILS) >= 5:
                send(self, 429, page("Aguarde", '<div class="note err">Muitas tentativas. Aguarde 5 minutos.</div>', bare=True)); return
            with db() as c: row = c.execute("SELECT * FROM admin WHERE id=1").fetchone()
            if row and hmac.compare_digest(row["username"], val(form, "username")) and \
               hmac.compare_digest(row["password_hash"], hash_pw(val(form, "password"), row["salt"])):
                s = secrets.token_urlsafe(32); SESSIONS[s] = now + SESSION_TTL
                self.go("/", f"sid={s}; HttpOnly; SameSite=Strict; Path=/"); return
            LOGIN_FAILS.append(now)
            send(self, 401, page("Acesso negado", '<div class="note err">Credenciais inválidas.</div><a class="btn" href="/">Tentar novamente</a>', bare=True)); return
        if not self.authed(): self.go("/"); return
        if path == "/config":
            cfg = load_config()
            modo = val(form, "modo"); cfg["serpro_modo"] = modo if modo in ("", "demonstracao", "producao") else ""
            cfg["serpro_key"] = val(form, "key")
            if val(form, "secret"): cfg["serpro_secret"] = val(form, "secret")
            if val(form, "cnpja"): cfg["cnpja_key"] = val(form, "cnpja")
            save_config(cfg); SERPRO_TOKEN["v"] = None
            send(self, 200, tela_config('<div class="note ok">Configurações salvas.</div>')); return
        if path == "/history/clear":
            with db() as c: c.execute("DELETE FROM history")
            self.go("/history"); return
        self.go("/")

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def main():
    init_db()
    try:
        httpd = Server((HOST, PORT), Handler)
    except OSError:
        print(f"A porta {PORT} já está em uso — o aplicativo provavelmente já está aberto.")
        webbrowser.open(f"http://{HOST}:{PORT}"); return
    print(f"{APP_NAME} em http://{HOST}:{PORT}")
    print("Acesso limitado a este computador. Feche esta janela ou pressione Ctrl+C para encerrar.")
    threading.Timer(1.0, lambda: webbrowser.open(f"http://{HOST}:{PORT}")).start()
    try: httpd.serve_forever()
    except KeyboardInterrupt: print("\nAplicativo encerrado.")

if __name__ == "__main__":
    main()
