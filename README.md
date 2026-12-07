# Detector de Força Bruta em Logs SSH

Script em Python que analisa o `auth.log` do Linux e detecta tentativas de **força bruta** contra o SSH, sinalizando como **crítico** quando o atacante consegue fazer login depois das falhas.

> **Log 100% fictício.** Os IPs usados pertencem às faixas reservadas para documentação (RFC 5737). Projeto de estudo em detecção e monitoramento de segurança (blue team).

## O problema

Servidores expostos à internet recebem milhares de tentativas de login automatizadas. Olhar o log linha por linha é impossível. É preciso uma **regra de detecção** que separe o erro de senha ocasional de um usuário de um ataque.

## Como a detecção funciona

1. **Leitura do log** com uma expressão regular que extrai horário, resultado (sucesso ou falha), usuário e IP. Linhas que não interessam são ignoradas.
2. **Janela deslizante por IP:** para cada IP, o script mantém só as falhas dos últimos *X* minutos. Se chegar a *N* falhas, dispara um alerta.
3. **Correlação:** se o mesmo IP faz um **login bem-sucedido depois do alerta**, a severidade sobe para **CRÍTICA**, porque provavelmente a senha foi descoberta.

```
Regra: 10+ falhas em 5 min por IP

[CRÍTICA] 203.0.113.50 - 10 falhas até 11:00:54 | LOGIN APÓS ATAQUE: deploy em 11:04:05
```

## Como rodar

Usa apenas a biblioteca padrão do Python, sem instalar nada:

```bash
python src/gerar_log.py
python src/detectar.py                        # regra padrão: 10 falhas em 5 minutos
python src/detectar.py --limite 8 --janela 60 # regra mais sensível
```

## Limitação conhecida, e por que ela importa

O log fictício inclui um **ataque lento** (uma tentativa a cada 7 minutos), feito para escapar de regras de janela curta. Com a regra padrão ele **não é detectado**. Com uma janela de 60 minutos, ele aparece.

Esse é o dilema real de quem escreve regras de detecção: janelas curtas geram menos falsos positivos, mas deixam passar ataques lentos. Janelas longas pegam mais, mas fazem mais barulho.

## Conceitos demonstrados

- Leitura e interpretação de logs de autenticação
- Regras de detecção com janela de tempo (o mesmo raciocínio usado em regras de SIEM)
- Correlação de eventos (falhas seguidas de sucesso)
- Ajuste de limiares e o equilíbrio entre falso positivo e falso negativo

## Tecnologias

Python (biblioteca padrão: `re`, `collections.deque`, `argparse`, `csv`)
