# Verificador de vazamentos

Programa de estudo que confere se um e-mail, uma senha ou uma empresa aparece em
vazamentos de dados conhecidos. É grátis e não pede cadastro.

> Use só com os seus e-mails ou com os de quem autorizou. Consultar dados de
> outras pessoas sem permissão pode violar a LGPD.

## Jeito mais fácil: o site

Abra **https://ftlima779-hub.github.io/vazamentos/** no navegador, digite o e-mail,
a senha ou o site da empresa e toque em Verificar. Não precisa instalar nada.

A página é o arquivo `index.html` deste repositório. Ela também funciona se você
baixar o arquivo e abrir no navegador.

## Versão para terminal (Python)

1. Instale o Python 3 (em python.org; no Windows, marque "Add Python to PATH").
2. Abra o terminal na pasta do arquivo e rode:

```
python vazamentos.py                       # abre um menu
python vazamentos.py email voce@gmail.com  # um ou mais e-mails
python vazamentos.py senha                 # testa senhas (digitação escondida)
python vazamentos.py empresa canva.com     # vazamentos de uma empresa
python vazamentos.py email voce@gmail.com --salvar resultado.json
python vazamentos.py email voce@gmail.com --curto    # sem as descrições
```

`--salvar` guarda as respostas brutas das APIs em JSON. Abra esse arquivo para
ver exatamente o que cada serviço devolveu.

## O que cada consulta mostra

| Consulta | Fonte | O que você descobre |
|---|---|---|
| `email` | XposedOrNot | Em quais vazamentos o e-mail apareceu, o ano, o site, quantas contas vazaram, que tipo de dado vazou (senha, cartão, CPF, telefone…) e como a senha estava guardada |
| `senha` | Pwned Passwords | Se uma senha está nas listas de senhas vazadas e quantas vezes ela aparece |
| `empresa` | Have I Been Pwned + XposedOrNot | Todos os vazamentos registrados de um site ou empresa, com a data e os dados expostos |

## "Se não mostra a senha, como sei se vazou?"

Você descobre em duas etapas:

1. **A consulta de e-mail diz em quais vazamentos a sua senha estava** e como o
   site a guardava:
   - **Texto puro:** quem tem o arquivo lê a senha direto. Considere que ela é pública.
   - **Hash fraco:** a senha estava embaralhada de um jeito fácil de desfazer.
     Considere que ela também é pública.
   - **Hash forte:** é mais difícil de descobrir, mas senhas simples ainda caem.
2. **A consulta de senha confirma.** Digite as senhas que você usa ou já usou. Se
   uma delas aparecer, ela está nas listas que criminosos usam para invadir contas.

Para se proteger, você não precisa ver a senha vazada: precisa saber **qual senha
trocar**. As ferramentas que mostram a senha de qualquer e-mail usam bases
roubadas e vendidas ilegalmente. Usar uma delas é crime, mesmo "só para testar".

## Como a senha é verificada sem sair do seu computador (k-anonimato)

1. O programa calcula o SHA-1 da senha, por exemplo `7C4A8D09CA3762AF61E59520943DC26494F8941B`.
2. Ele envia só os 5 primeiros caracteres (`7C4A8`) para o Pwned Passwords.
3. O serviço devolve centenas de hashes que começam com esses 5 caracteres, e o
   programa procura o resto do hash na lista, **no seu computador**.
4. O cabeçalho `Add-Padding` faz o serviço misturar resultados falsos na resposta,
   para que nem o tamanho dela revele algo.

O serviço nunca recebe a senha nem o hash completo.

## Limites

- A XposedOrNot grátis aceita **25 consultas de e-mail por hora e 100 por dia**.
- "Nenhum vazamento" não garante 100%. A base só tem vazamentos que se tornaram
  públicos, e o dono de um e-mail pode ocultar os resultados dele.
- As bases não dizem o número do cartão nem a senha. Elas só dizem que esse dado
  estava no vazamento.

## Para estudar mais

- Hash, sal e por que bcrypt é melhor que MD5 ou SHA-1 para guardar senhas
- Credential stuffing: por que reusar a mesma senha é o maior risco
- k-anonimato e privacidade em APIs
- LGPD: o que uma empresa precisa fazer quando vaza dados (art. 48)
- Documentação das APIs: haveibeenpwned.com/API/v3 e xposedornot.com/api_doc
