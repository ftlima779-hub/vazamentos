#!/usr/bin/env python3
"""
Verificador de vazamentos de dados (para estudo).

Consulta três bases públicas e gratuitas, sem cadastro nem chave:
  - XposedOrNot ........ em quais vazamentos um e-mail aparece e o que vazou
  - Pwned Passwords .... se uma senha já apareceu em vazamentos (e quantas vezes)
  - Have I Been Pwned .. catálogo público de vazamentos de empresas/sites

Use apenas com seus próprios e-mails ou de pessoas que autorizaram.
Só usa a biblioteca padrão do Python (3.8 ou mais novo).

Exemplos:
  python vazamentos.py                         (abre o menu)
  python vazamentos.py email voce@gmail.com
  python vazamentos.py senha
  python vazamentos.py empresa canva.com
  python vazamentos.py email voce@gmail.com --salvar relatorio.json
  python vazamentos.py email voce@gmail.com --curto   (sem as descrições)
"""
import argparse
import getpass
import hashlib
import html
import json
import os
import re
import shutil
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "verificador-vazamentos-estudo/1.0 (python-urllib)"
XON = "https://api.xposedornot.com/v1"
HIBP = "https://haveibeenpwned.com/api/v3"
PWNED = "https://api.pwnedpasswords.com/range/"

AVISO = ("Use só com seus e-mails ou de quem autorizou. Consultar dados de "
         "outras pessoas sem permissão pode violar a LGPD.")

# ---------------------------------------------------------------- saída
try:
    sys.stdout.reconfigure(errors="replace")
except Exception:
    pass

COR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if COR and os.name == "nt":
    os.system("")  # liga as cores no terminal do Windows


def _c(cod, t):
    return f"\033[{cod}m{t}\033[0m" if COR else str(t)


def vermelho(t): return _c("1;31", t)
def amarelo(t): return _c("1;33", t)
def verde(t): return _c("1;32", t)
def negrito(t): return _c("1", t)
def fraco(t): return _c("2", t)


def largura():
    return max(50, min(100, shutil.get_terminal_size((90, 20)).columns - 2))


def bloco(texto, recuo="    "):
    """Quebra o texto na largura do terminal; marcadores (• -) só na 1ª linha."""
    seguinte = re.sub(r"[•\-]", " ", recuo)
    print(textwrap.fill(texto, largura(), initial_indent=recuo,
                        subsequent_indent=seguinte))


def num(n):
    try:
        return f"{int(n):,}".replace(",", ".")
    except (TypeError, ValueError):
        return str(n or "?")


def titulo(t):
    print()
    print(negrito("═" * 3 + f" {t} " + "═" * max(3, largura() - len(t) - 5)))


# ---------------------------------------------------------------- rede
class ErroAPI(Exception):
    pass


REGISTRO = []  # respostas brutas, para --salvar
CURTO = False  # --curto: esconde as descrições dos vazamentos


def baixar(url, cabecalhos=None, tentativas=3):
    """GET simples. Devolve (status, texto). Repete em falha de rede ou 429 curto."""
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(cabecalhos or {})
    host = urllib.parse.urlparse(url).netloc
    for n in range(tentativas):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            corpo = e.read().decode("utf-8", "replace")
            espera = e.headers.get("Retry-After")
            espera = int(espera) if espera and espera.isdigit() else 2 * (n + 1)
            if e.code == 429 and n < tentativas - 1 and espera <= 10:
                time.sleep(espera)
                continue
            return e.code, corpo
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if n < tentativas - 1:
                time.sleep(2 * (n + 1))
                continue
            motivo = getattr(e, "reason", e)
            raise ErroAPI(f"Sem conexão com {host} ({motivo}). Confira sua internet.")
    raise ErroAPI(f"{host} não respondeu.")


def json_de(status, corpo, servico):
    if status == 429:
        raise ErroAPI(f"{servico}: limite gratuito de consultas atingido. "
                      "Espere um pouco (a XposedOrNot permite 25 por hora e 100 por dia).")
    if status != 200:
        raise ErroAPI(f"{servico} respondeu com erro {status}.")
    try:
        return json.loads(corpo)
    except json.JSONDecodeError:
        raise ErroAPI(f"{servico} mandou uma resposta que não é JSON.")


# ---------------------------------------------------------------- tipos de dado
TRADUCAO = {
    "email addresses": "E-mails", "passwords": "Senhas",
    "historical passwords": "Senhas antigas", "password hints": "Dicas de senha",
    "usernames": "Nomes de usuário", "names": "Nomes", "phone numbers": "Telefones",
    "physical addresses": "Endereços", "dates of birth": "Datas de nascimento",
    "years of birth": "Ano de nascimento", "ages": "Idades", "genders": "Gênero",
    "ip addresses": "Endereços IP", "geographic locations": "Localização",
    "gps coordinates": "Coordenadas GPS",
    "credit cards": "Cartões de crédito",
    "credit card info": "Dados de cartão de crédito",
    "credit card details": "Dados de cartão de crédito",
    "partial credit card data": "Dados parciais de cartão",
    "credit card cvv": "CVV do cartão",
    "bank account numbers": "Contas bancárias",
    "account balances": "Saldos de conta",
    "financial transactions": "Transações financeiras",
    "purchases": "Compras", "income levels": "Faixa de renda",
    "social security numbers": "Nº de documento pessoal (tipo CPF/SSN)",
    "government issued ids": "Documentos de identidade",
    "government ids": "Documentos de identidade",
    "partial government issued ids": "Documentos de identidade (parcial)",
    "passport numbers": "Passaportes",
    "security questions and answers": "Perguntas de segurança",
    "mothers maiden names": "Nome da mãe",
    "auth tokens": "Tokens de acesso", "encrypted keys": "Chaves criptografadas",
    "private messages": "Mensagens privadas", "chat logs": "Conversas",
    "email messages": "Mensagens de e-mail",
    "social media profiles": "Perfis de redes sociais",
    "job titles": "Cargos", "employers": "Empregadores", "occupations": "Profissões",
    "education levels": "Escolaridade", "marital statuses": "Estado civil",
    "spoken languages": "Idiomas", "languages": "Idiomas", "time zones": "Fuso horário",
    "website activity": "Atividade no site", "device information": "Dados do aparelho",
    "browser user agent details": "Navegador usado",
    "profile photos": "Fotos de perfil", "photos": "Fotos", "avatars": "Avatares",
    "salutations": "Pronome de tratamento", "nationalities": "Nacionalidade",
    "vehicle details": "Dados de veículo", "licence plates": "Placas de veículo",
    "physical attributes": "Características físicas",
    "personal health data": "Dados de saúde", "medical conditions": "Condições médicas",
    "sexual orientations": "Orientação sexual", "religions": "Religião",
    "political views": "Opinião política", "races": "Raça/etnia",
    "ethnicities": "Raça/etnia", "homepage urls": "Sites pessoais",
    "instant messenger identities": "Contas de mensageiro",
    "support tickets": "Chamados de suporte",
    "vehicle registration numbers": "Placas de veículo",
    "browser user agents": "Navegador usado", "titles": "Cargos",
}

RE_CARTAO = re.compile(r"credit card|card (info|details|cvv|number)|payment card|cvv", re.I)
RE_BANCO = re.compile(r"bank|account balance|financial transaction|iban", re.I)
RE_DOC = re.compile(r"social security|government|passport|national id|tax (id|number)|"
                    r"driver.?s? licen|\bcpf\b", re.I)
RE_SENHA = re.compile(r"^(historical )?passwords?$|^passwords history$", re.I)
RE_CONTATO = re.compile(r"phone|physical address|dates? of birth", re.I)


def traduz(tipo):
    return TRADUCAO.get(tipo.strip().lower(), tipo.strip())


def separar_tipos(texto):
    """'Email addresses;Passwords' -> ['Email addresses', 'Passwords']"""
    if isinstance(texto, list):
        partes = texto
    else:
        partes = [p for p in str(texto or "").split(";")]
    saida = []
    for p in partes:
        for s in str(p).split(","):
            s = s.strip()
            if s and s not in saida:
                saida.append(s)
    return saida


RISCO_SENHA = {
    "plaintext": (vermelho, "EM TEXTO PURO: quem tem o arquivo vazado lê a senha direto."),
    "easytocrack": (vermelho, "hash fraco: dá pra descobrir a maioria das senhas com "
                              "programas de quebra. Trate como exposta."),
    "hardtocrack": (amarelo, "hash forte: difícil de quebrar, mas senhas simples "
                             "ou comuns ainda podem ser descobertas."),
}


# ---------------------------------------------------------------- e-mail
RE_EMAIL = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def consultar_email(email):
    url = f"{XON}/breach-analytics?email={urllib.parse.quote(email)}"
    status, corpo = baixar(url)
    if status == 404:
        raise ErroAPI("A XposedOrNot recusou esse e-mail (formato inválido) "
                      "ou teve um erro interno. Tente de novo em instantes.")
    dados = json_de(status, corpo, "XposedOrNot")
    REGISTRO.append({"tipo": "email", "email": email, "fonte": url, "resposta": dados})
    return dados


def mostrar_email(email, dados):
    titulo(email)
    eb = dados.get("ExposedBreaches") or {}
    lista, vistos = [], set()
    for b in list(eb.get("breaches_details") or []) + \
            list(eb.get("sensitive_breaches_details") or []):
        chave = (b.get("breach"), b.get("domain"), b.get("xposed_date"))
        if chave not in vistos:  # a API às vezes repete o mesmo vazamento
            vistos.add(chave)
            lista.append(b)
    colas = (dados.get("PastesSummary") or {}).get("cnt") or 0

    if not lista:
        print(verde("  Nenhum vazamento encontrado para este e-mail."))
        bloco("Isso não garante 100%: a base só cobre vazamentos que se tornaram "
              "públicos, e o dono do e-mail pode ter ocultado os resultados.", "  ")
        if colas:
            print(amarelo(f"  Mas apareceu em {colas} publicação(ões) de texto (pastes)."))
        return {"email": email, "vazamentos": 0}

    def ano(b):
        try:
            return int(b.get("xposed_date") or 0)
        except ValueError:
            return 0
    lista.sort(key=ano, reverse=True)

    risco = ((dados.get("BreachMetrics") or {}).get("risk") or [{}])[0]
    rotulo = {"low": "Baixo", "medium": "Médio", "high": "Alto",
              "critical": "Crítico"}.get(str(risco.get("risk_label", "")).lower(),
                                         risco.get("risk_label", "?"))
    print(vermelho(f"  Apareceu em {len(lista)} vazamento(s)") +
          f"   Risco geral (cálculo da XposedOrNot): {negrito(rotulo)}"
          f" ({risco.get('risk_score', '?')}/100)")

    com_senha, senha_clara, cartao, banco, docs, contato = [], [], [], [], [], []
    for i, b in enumerate(lista, 1):
        nome = b.get("breach") or "?"
        tipos = separar_tipos(b.get("xposed_data"))
        print()
        linha = f"  {i:>2}. {negrito(nome)} ({b.get('xposed_date') or 'ano ?'})"
        if b.get("domain"):
            linha += f" · {b['domain']}"
        if b.get("xposed_records"):
            linha += f" · {num(b['xposed_records'])} contas"
        print(linha)
        if tipos:
            bloco("Dados expostos: " + ", ".join(traduz(t) for t in tipos), "      ")
        risco_s = str(b.get("password_risk") or "").lower()
        tem_senha = any(RE_SENHA.search(t) for t in tipos)
        if tem_senha or risco_s in RISCO_SENHA:
            com_senha.append(nome)
            cor, txt = RISCO_SENHA.get(risco_s, (amarelo, "forma de armazenamento não informada."))
            if risco_s in ("plaintext", "easytocrack"):
                senha_clara.append(nome)
            bloco(cor("Senha: ") + txt, "      ")
        if any(RE_CARTAO.search(t) for t in tipos):
            cartao.append(nome)
            print("      " + vermelho("Atenção: dados de cartão neste vazamento."))
        if any(RE_BANCO.search(t) for t in tipos):
            banco.append(nome)
        if any(RE_DOC.search(t) for t in tipos):
            docs.append(nome)
        if any(RE_CONTATO.search(t) for t in tipos):
            contato.append(nome)
        if b.get("industry"):
            print(fraco(f"      Setor: {b['industry']}") +
                  ("" if str(b.get("verified", "")).lower() == "yes"
                   else fraco(" · vazamento não verificado")))
        if b.get("details") and not CURTO:
            bloco(fraco(re.sub(r"<[^>]+>", "", html.unescape(b["details"]))), "      ")

    print()
    print(negrito("  Resumo"))

    def item(rotulo, nomes, cor=vermelho):
        if nomes:
            bloco(cor(f"{rotulo} em {len(nomes)}: ") + ", ".join(nomes), "   • ")
        else:
            print("   • " + verde(f"{rotulo}: nenhum"))
    item("Senhas expostas", com_senha)
    if senha_clara:
        item("Senhas legíveis ou fáceis de quebrar", senha_clara)
    item("Dados de cartão", cartao)
    item("Dados bancários/financeiros", banco)
    item("Documentos pessoais", docs)
    item("Telefone, endereço ou nascimento", contato, amarelo)
    if colas:
        print("   • " + amarelo(f"Publicado em {colas} texto(s) público(s) (pastes)"))

    print()
    print(negrito("  O que fazer"))
    passos = []
    if com_senha:
        passos.append("Troque a senha dos sites acima e de QUALQUER outro onde você "
                      "usou a mesma senha (é assim que invadem contas: testando a senha "
                      "vazada em outros sites).")
        passos.append("Teste as senhas que você usa com a opção 'senha' deste programa.")
    passos.append("Ative a verificação em duas etapas, principalmente no e-mail, "
                  "banco e redes sociais.")
    if cartao or banco:
        passos.append("Houve dado de cartão/banco: confira a fatura e, se o cartão "
                      "ainda for o mesmo, peça um novo ao banco.")
    if docs:
        passos.append("Houve documento pessoal: fique atento a golpes e cadastre "
                      "alertas de uso do seu CPF (ex.: Registrato do Banco Central).")
    if contato:
        passos.append("Telefone/endereço vazados alimentam golpes: desconfie de "
                      "mensagens que já sabem seus dados.")
    for p in passos:
        bloco(p, "   - ")

    return {"email": email, "vazamentos": len(lista), "com_senha": com_senha,
            "cartao": cartao, "docs": docs}


# ---------------------------------------------------------------- senha
def consultar_senha(senha):
    """Só os 5 primeiros caracteres do SHA-1 saem do computador (k-anonimato)."""
    h = hashlib.sha1(senha.encode("utf-8")).hexdigest().upper()
    prefixo, sufixo = h[:5], h[5:]
    status, corpo = baixar(PWNED + prefixo, {"Add-Padding": "true", "Accept": "text/plain"})
    if status != 200:
        raise ErroAPI(f"Pwned Passwords respondeu com erro {status}.")
    for linha in corpo.splitlines():
        s, _, c = linha.partition(":")
        if s.strip().upper() == sufixo:
            try:
                return int(c.strip())
            except ValueError:
                return 0
    return 0


def mostrar_senha(vezes):
    if vezes > 0:
        print(vermelho(f"  VAZOU: essa senha aparece {num(vezes)} vez(es) em vazamentos."))
        bloco("Ela está nas listas que criminosos usam para tentar entrar em contas. "
              "Pare de usar em todos os sites.", "  ")
    else:
        print(verde("  Não encontrada em nenhum vazamento conhecido."))
        bloco("Isso não quer dizer que é forte: use senhas longas e diferentes "
              "em cada site (um gerenciador de senhas ajuda).", "  ")


def loop_senha():
    print(fraco("  A senha não aparece na tela e não é enviada: só os 5 primeiros "
                "caracteres de um código (hash SHA-1) dela saem do computador."))
    while True:
        try:
            s = getpass.getpass("  Senha para testar (Enter vazio para voltar): ")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not s:
            return
        try:
            mostrar_senha(consultar_senha(s))
        except ErroAPI as e:
            print(vermelho(f"  {e}"))
        s = None


# ---------------------------------------------------------------- empresa
def normalizar_dominio(t):
    t = t.strip().lower()
    if "://" in t:
        t = urllib.parse.urlparse(t).netloc
    t = t.split("/")[0].split(":")[0]
    return t[4:] if t.startswith("www.") else t


def consultar_empresa(termo):
    termo = termo.strip()
    eh_dominio = "." in termo
    alvo = normalizar_dominio(termo) if eh_dominio else termo.lower()
    hibp, xon, avisos = [], [], []

    try:
        if eh_dominio:
            url = f"{HIBP}/breaches?domain={urllib.parse.quote(alvo)}"
        else:
            url = f"{HIBP}/breaches"
        dados = json_de(*baixar(url), "Have I Been Pwned")
        if not eh_dominio:
            dados = [b for b in dados if alvo in " ".join(
                str(b.get(k, "")) for k in ("Name", "Title", "Domain")).lower()]
        hibp = dados
        REGISTRO.append({"tipo": "empresa", "termo": termo, "fonte": url, "resposta": hibp})
    except ErroAPI as e:
        avisos.append(str(e))

    try:
        url = f"{XON}/breaches" + (f"?domain={urllib.parse.quote(alvo)}" if eh_dominio else "")
        status, corpo = baixar(url)
        if status == 400:
            raise ErroAPI("XposedOrNot: domínio inválido.")
        dados = json_de(status, corpo, "XposedOrNot").get("exposedBreaches") or []
        if not eh_dominio:
            dados = [b for b in dados if alvo in " ".join(
                str(b.get(k, "")) for k in ("breachID", "domain")).lower()]
        xon = dados
        REGISTRO.append({"tipo": "empresa", "termo": termo, "fonte": url, "resposta": xon})
    except ErroAPI as e:
        avisos.append(str(e))
    return hibp, xon, avisos


def mostrar_empresa(termo, hibp, xon, avisos):
    titulo(f"Vazamentos de: {termo}")
    for a in avisos:
        print(amarelo(f"  {a}"))
    if not hibp and not xon:
        print(verde("  Nenhum vazamento registrado nas duas bases."))
        if "." not in termo:
            print(fraco("  Dica: tente pelo site, ex.: empresa.com.br"))
        return

    if hibp:
        print(negrito(f"\n  Fonte: Have I Been Pwned ({len(hibp)})"))
        for b in sorted(hibp, key=lambda x: x.get("BreachDate", ""), reverse=True):
            print()
            print(f"  • {negrito(b.get('Title') or b.get('Name'))} · "
                  f"vazou em {b.get('BreachDate', '?')} · {b.get('Domain') or 'sem site'} · "
                  f"{num(b.get('PwnCount'))} contas")
            tipos = b.get("DataClasses") or []
            bloco("Dados expostos: " + ", ".join(traduz(t) for t in tipos), "      ")
            if any(RE_CARTAO.search(t) for t in tipos):
                print("      " + vermelho("Atenção: dados de cartão neste vazamento."))
            marcas = []
            if not b.get("IsVerified"):
                marcas.append("não verificado")
            if b.get("IsFabricated"):
                marcas.append("provavelmente falso")
            if b.get("IsSpamList"):
                marcas.append("lista de spam")
            if b.get("IsStealerLog"):
                marcas.append("logs de vírus ladrão de senhas")
            if b.get("IsMalware"):
                marcas.append("malware")
            if b.get("IsSensitive"):
                marcas.append("sensível")
            if marcas:
                print(amarelo("      " + " · ".join(marcas)))
            desc = re.sub(r"<[^>]+>", "", html.unescape(b.get("Description") or ""))
            if desc and not CURTO:
                bloco(fraco(desc), "      ")

    if xon:
        print(negrito(f"\n  Fonte: XposedOrNot ({len(xon)})"))
        for b in sorted(xon, key=lambda x: x.get("breachedDate") or "", reverse=True):
            print()
            print(f"  • {negrito(b.get('breachID'))} · vazou em "
                  f"{(b.get('breachedDate') or '?')[:10]} · {b.get('domain') or 'sem site'} · "
                  f"{num(b.get('exposedRecords'))} contas")
            tipos = separar_tipos(b.get("exposedData"))
            bloco("Dados expostos: " + ", ".join(traduz(t) for t in tipos), "      ")
            risco_s = str(b.get("passwordRisk") or "").lower()
            if risco_s in RISCO_SENHA:
                cor, txt = RISCO_SENHA[risco_s]
                bloco(cor("Senha: ") + txt, "      ")
            if any(RE_CARTAO.search(t) for t in tipos):
                print("      " + vermelho("Atenção: dados de cartão neste vazamento."))
            if b.get("exposureDescription") and not CURTO:
                bloco(fraco(b["exposureDescription"]), "      ")
            if b.get("referenceURL"):
                print(fraco(f"      Fonte da notícia: {b['referenceURL']}"))


# ---------------------------------------------------------------- execução
def rodar_emails(emails):
    validos = []
    for e in emails:
        e = e.strip()
        if not e:
            continue
        if RE_EMAIL.match(e):
            validos.append(e)
        else:
            print(amarelo(f"  Ignorado (não parece e-mail): {e}"))
    if len(validos) > 25:
        print(amarelo("  A XposedOrNot grátis aceita 25 consultas por hora; "
                      "as que passarem disso vão falhar."))
    for n, e in enumerate(validos):
        if n:
            time.sleep(1.2)  # respeita o limite de 2 por segundo
        try:
            mostrar_email(e, consultar_email(e))
        except ErroAPI as err:
            titulo(e)
            print(vermelho(f"  {err}"))


def salvar(caminho):
    if not caminho:
        return
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(REGISTRO, f, ensure_ascii=False, indent=2)
    print(fraco(f"\n  Respostas brutas das APIs salvas em {caminho}"))


def menu():
    print(negrito("\nVerificador de vazamentos"))
    print(fraco(f"  {AVISO}"))
    while True:
        print("\n  1) Verificar e-mail\n  2) Verificar senha\n"
              "  3) Pesquisar vazamentos de uma empresa\n  0) Sair")
        try:
            op = input("  Escolha: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        try:
            if op == "1":
                txt = input("  E-mail(s), separados por espaço: ")
                rodar_emails(txt.replace(",", " ").split())
            elif op == "2":
                loop_senha()
            elif op == "3":
                termo = input("  Site ou nome da empresa (ex.: canva.com): ").strip()
                if termo:
                    mostrar_empresa(termo, *consultar_empresa(termo))
            elif op in ("0", "s", "sair", "q"):
                return
        except ErroAPI as e:
            print(vermelho(f"  {e}"))
        except (EOFError, KeyboardInterrupt):
            print()


def principal():
    ap = argparse.ArgumentParser(
        description="Verifica vazamentos de e-mail, senha e empresas. " + AVISO,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    pe = sub.add_parser("email", help="em quais vazamentos o e-mail aparece")
    pe.add_argument("emails", nargs="*", help="um ou mais e-mails")
    pe.add_argument("--arquivo", help="arquivo .txt com um e-mail por linha")
    pe.add_argument("--salvar", help="salva as respostas brutas em JSON")
    pe.add_argument("--curto", action="store_true", help="sem as descrições")
    ps = sub.add_parser("senha", help="se uma senha já vazou (digitada escondida)")
    ps.add_argument("--salvar", help=argparse.SUPPRESS)
    pc = sub.add_parser("empresa", help="vazamentos de uma empresa (site ou nome)")
    pc.add_argument("termo", help="ex.: canva.com ou canva")
    pc.add_argument("--salvar", help="salva as respostas brutas em JSON")
    pc.add_argument("--curto", action="store_true", help="sem as descrições")
    a = ap.parse_args()
    global CURTO
    CURTO = getattr(a, "curto", False)

    try:
        if a.cmd == "email":
            emails = list(a.emails)
            if a.arquivo:
                with open(a.arquivo, encoding="utf-8") as f:
                    emails += [l.strip() for l in f if l.strip() and not l.startswith("#")]
            if not emails:
                ap.error("informe ao menos um e-mail")
            print(fraco(AVISO))
            rodar_emails(emails)
            salvar(a.salvar)
        elif a.cmd == "senha":
            loop_senha()
        elif a.cmd == "empresa":
            mostrar_empresa(a.termo, *consultar_empresa(a.termo))
            salvar(a.salvar)
        else:
            menu()
    except ErroAPI as e:
        print(vermelho(str(e)))
        sys.exit(1)
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    principal()
