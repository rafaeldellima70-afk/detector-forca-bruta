"""
Gera um auth.log FICTÍCIO no formato do Linux (sshd), com:
- logins normais de usuários legítimos (com um erro de senha ocasional)
- um IP fazendo força bruta lenta, que não deve ser detectado com limiar alto
- um IP fazendo força bruta rápida, que termina com login bem-sucedido (possível invasão)

Os IPs usados pertencem às faixas reservadas para documentação (RFC 5737),
então não apontam para ninguém real.
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

SEMENTE = 5
SAIDA = Path(__file__).resolve().parent.parent / "data" / "auth.log"

USUARIOS = ["ana", "bruno", "carla", "deploy"]
IPS_LEGITIMOS = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
IP_ATAQUE_RAPIDO = "203.0.113.50"
IP_ATAQUE_LENTO = "198.51.100.77"


def linha(momento: datetime, sucesso: bool, usuario: str, ip: str, pid: int) -> str:
    resultado = "Accepted password" if sucesso else "Failed password"
    return f"{momento:%b %d %H:%M:%S} srv01 sshd[{pid}]: {resultado} for {usuario} from {ip} port {random.randint(30000, 65000)} ssh2"


def main() -> None:
    random.seed(SEMENTE)
    inicio = datetime(2026, 6, 10, 8, 0, 0)
    eventos = []

    # Tráfego normal ao longo do dia
    for _ in range(120):
        t = inicio + timedelta(minutes=random.randint(0, 600))
        ip, user = random.choice(IPS_LEGITIMOS), random.choice(USUARIOS)
        if random.random() < 0.1:                     # usuário errou a senha uma vez
            eventos.append((t, False, user, ip))
        eventos.append((t + timedelta(seconds=20), True, user, ip))

    # Ataque rápido: 40 tentativas em ~4 minutos e, no fim, acerta a senha
    t = inicio + timedelta(hours=3)
    for i in range(40):
        eventos.append((t + timedelta(seconds=6 * i), False, random.choice(["root", "admin", "deploy"]), IP_ATAQUE_RAPIDO))
    eventos.append((t + timedelta(seconds=245), True, "deploy", IP_ATAQUE_RAPIDO))

    # Ataque lento: 1 tentativa a cada 7 minutos, para fugir de limiares simples
    t = inicio + timedelta(hours=1)
    for i in range(12):
        eventos.append((t + timedelta(minutes=7 * i), False, "root", IP_ATAQUE_LENTO))

    eventos.sort(key=lambda e: e[0])
    SAIDA.parent.mkdir(exist_ok=True)
    SAIDA.write_text("\n".join(linha(t, ok, u, ip, 1000 + i) for i, (t, ok, u, ip) in enumerate(eventos)) + "\n")
    print(f"{len(eventos)} eventos gravados em {SAIDA}")


if __name__ == "__main__":
    main()
