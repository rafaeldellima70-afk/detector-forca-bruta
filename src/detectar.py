"""
Detector de força bruta em logs de autenticação SSH (auth.log do Linux).

Regra de detecção (janela deslizante):
  um IP com N ou mais falhas de login dentro de X minutos gera um alerta.
Severidade:
  CRÍTICA -> houve login bem-sucedido do mesmo IP logo após as falhas (possível comprometimento)
  ALTA    -> apenas tentativas

Usa só a biblioteca padrão do Python.

Uso:
    python src/detectar.py
    python src/detectar.py --log data/auth.log --limite 10 --janela 5
"""
import argparse
import csv
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent

# Expressão regular que extrai data, resultado, usuário e IP de uma linha do sshd.
# (?P<nome>...) dá nome a cada parte capturada, o que deixa o código mais legível.
PADRAO = re.compile(
    r"^(?P<data>\w{3} +\d+ \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<resultado>Failed|Accepted) password for (?:invalid user )?(?P<usuario>\S+) "
    r"from (?P<ip>[\d.]+)"
)


def ler_eventos(caminho: Path, ano: int):
    """Gera (momento, sucesso, usuario, ip) para cada linha reconhecida; ignora o resto."""
    with caminho.open(encoding="utf-8") as arquivo:
        for linha in arquivo:
            m = PADRAO.match(linha)
            if not m:
                continue
            # O auth.log não traz o ano, então ele é informado à parte
            momento = datetime.strptime(f"{ano} {m['data']}", "%Y %b %d %H:%M:%S")
            yield momento, m["resultado"] == "Accepted", m["usuario"], m["ip"]


def detectar(eventos, limite: int, janela: timedelta) -> list[dict]:
    falhas_recentes = defaultdict(deque)   # por IP: horários das falhas dentro da janela
    alertas = {}                           # um alerta por IP (o primeiro disparo)

    for momento, sucesso, usuario, ip in sorted(eventos):
        fila = falhas_recentes[ip]
        # Descarta da fila as falhas que já saíram da janela de tempo
        while fila and momento - fila[0] > janela:
            fila.popleft()

        if not sucesso:
            fila.append(momento)
            if len(fila) >= limite and ip not in alertas:
                alertas[ip] = {
                    "ip": ip, "inicio": fila[0], "disparo": momento,
                    "falhas_na_janela": len(fila), "severidade": "ALTA",
                    "login_sucesso_apos": "",
                }
        elif ip in alertas and not alertas[ip]["login_sucesso_apos"]:
            # Sucesso depois de um ataque detectado: sinal forte de senha descoberta
            alertas[ip].update(severidade="CRÍTICA", login_sucesso_apos=f"{usuario} em {momento:%H:%M:%S}")
    return list(alertas.values())


def main() -> None:
    parser = argparse.ArgumentParser(description="Detecta força bruta em auth.log (SSH).")
    parser.add_argument("--log", type=Path, default=RAIZ / "data" / "auth.log")
    parser.add_argument("--limite", type=int, default=10, help="falhas para disparar alerta")
    parser.add_argument("--janela", type=float, default=5, help="janela em minutos")
    parser.add_argument("--ano", type=int, default=2026)
    args = parser.parse_args()

    alertas = detectar(ler_eventos(args.log, args.ano), args.limite, timedelta(minutes=args.janela))

    saida = RAIZ / "output"
    saida.mkdir(exist_ok=True)
    with (saida / "alertas.csv").open("w", newline="", encoding="utf-8") as f:
        campos = ["severidade", "ip", "inicio", "disparo", "falhas_na_janela", "login_sucesso_apos"]
        escritor = csv.DictWriter(f, fieldnames=campos)
        escritor.writeheader()
        escritor.writerows(alertas)

    print(f"Regra: {args.limite}+ falhas em {args.janela:g} min por IP\n")
    if not alertas:
        print("Nenhum alerta.")
    for a in alertas:
        extra = f" | LOGIN APÓS ATAQUE: {a['login_sucesso_apos']}" if a["login_sucesso_apos"] else ""
        print(f"[{a['severidade']}] {a['ip']} - {a['falhas_na_janela']} falhas até {a['disparo']:%H:%M:%S}{extra}")


if __name__ == "__main__":
    main()
