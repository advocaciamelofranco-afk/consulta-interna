# Consulta Interna

Ferramenta interna da Melo Franco Advocacia para consultas de **CNPJ, CPF, telefone, CEP e endereço** em fontes públicas.

## Versão web (esta página)

Abra `index.html` no navegador ou acesse pelo GitHub Pages. Tudo roda no navegador; não há servidor.

| Consulta | O que traz | Fonte |
|---|---|---|
| CNPJ | Razão social, situação, abertura, natureza, porte, capital, Simples/MEI, CNAEs, endereço, contato, sócios | BrasilAPI → CNPJ.ws → ReceitaWS (base pública da Receita) |
| CPF | Validação e região fiscal de emissão | Cálculo local |
| Telefone | Validação, tipo, DDD/UF, cidades do DDD, WhatsApp | Cálculo local + BrasilAPI |
| CEP | Logradouro, bairro, cidade, UF, IBGE, linha para petição | ViaCEP → BrasilAPI |
| Endereço → CEP | CEPs pela rua/cidade/UF | ViaCEP |

O histórico fica só no navegador de quem usa (CPF e telefone mascarados).

## Versão Windows (`windows/`)

Servidor local em Python (127.0.0.1), com login, histórico em SQLite e integração opcional com a API **Consulta CPF do Serpro** (nome e situação cadastral; serviço contratado). Veja `windows/LEIA-ME.txt`.

## Limites

- Não existe fonte pública para descobrir o titular de um CPF ou de uma linha telefônica.
- A base pública do CNPJ pode ter alguns dias de defasagem; para prova, use o comprovante oficial da Receita.
