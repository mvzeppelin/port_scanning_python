# TCP Scanner (Connect + SYN + DNS + JSON)

Scanner TCP em Python com suporte a:

- TCP Connect Scan (-s T)
- TCP SYN Scan stealth (-s S)
- IP, lista de IPs, rede/máscara e hostname (DNS)
- Hostnames com múltiplos IPs (CDN / round-robin)
- Output humano (default)
- Output JSON estruturado opcional
- Multi-thread
- Sem warnings ARP

Estilo profissional (inspirado no nmap)

## 📌 Recursos
### ✔ Tipos de scan
- TCP Connect Scan
  - Usa connect() do sistema operacional
  - Não requer privilégios de root
  - Similar ao nmap -sT

- TCP SYN Scan (Stealth)
  - Usa raw sockets (Scapy)
  - Requer root
  - Envia RST após SYN-ACK
  - Similar ao nmap -sS

### ✔ Tipos de alvo suportados (-t)

IP único

`192.168.1.1`


Lista de IPs

`192.168.1.1,192.168.1.10`


Rede/máscara

`192.168.1.0/24`


Hostname / FQDN

`google.com`


Mistura de tudo

`google.com,192.168.1.1,10.0.0.0/24`

### ✔ Portas suportadas (-p)

Porta única

`80`


Lista de portas

`22,80,443`


Range de portas

`1-1024`


Combinação

`22,80,8000-8100`

### ✔ DNS inteligente

- Resolve A records
- Suporta múltiplos IPs por hostname
- Mantém o mapeamento hostname → IP
- Mostra hostname no output quando aplicável

Exemplo:

`[OPEN] google.com (142.250.218.14):443`

### ✔ Output

- Padrão (humano)
  - Ideal para uso interativo

- JSON estruturado (--json)
  - Ideal para automação, pipelines, SIEM, SOAR

## 📦 Instalação
### Requisitos

- Python 3.8+
- Linux ou macOS
- Windows: apenas TCP connect scan

### Instalar dependências
`pip install scapy`


Para SYN scan, execute como root:

`sudo python scanner.py ...`

## 🚀 Uso
### Ajuda
`python scanner.py -h`

### TCP Connect Scan (default)
`python scanner.py -t 192.168.1.1 -p 22,80,443`

### SYN Scan (stealth)
`sudo python scanner.py -t 10.0.0.0/24 -p 1-1024 -s S`

### Scan usando hostname
`python scanner.py -t google.com -p 80,443`

### Misturando alvos
```
sudo python scanner.py \
  -t google.com,192.168.1.1,10.0.0.0/24 \
  -p 22,80,443 \
  -s S
```

### Ajustando threads
`python scanner.py -t 192.168.1.0/24 -p 80 -T 200`

### Output JSON estruturado
`sudo python scanner.py -t google.com -p 443 -s S --json`


Saída:
```
[
  {
    "hostname": "google.com",
    "ip": "142.250.218.14",
    "port": 443,
    "state": "open",
    "scan_type": "syn"
  }
]
```

## 🧠 Comportamento inteligente

- Check de root feito uma única vez
- Resolve automaticamente o MAC do gateway
- Elimina warnings de ARP
- Deduplica IPs
- Não cria threads desnecessárias
- RST enviado após SYN-ACK (stealth correto)

## ⚠️ Observações legais

Este script deve ser usado apenas em ambientes autorizados, como:

- Laboratórios
- Pentests com permissão
- Redes próprias

O uso não autorizado pode violar leis locais.

## 📄 Licença

Uso educacional / defensivo.

Adapte conforme sua política ou projeto.