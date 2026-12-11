# CRM SS Capital Prime — versão de TESTE (Render gratuito)

Versão standalone e leve do CRM, feita só para os vendedores testarem.
**Use somente dados inventados.** Nada de CPF, documento, comprovante ou cliente real.
Os dados ficam num arquivo local do servidor e **podem sumir** em redeploy/restart
(no plano gratuito do Render o disco é efêmero e o serviço "dorme" após ~15 min sem uso,
demorando cerca de 1 minuto para acordar no primeiro acesso).

Node.js puro, sem dependências: não precisa de `npm install`.

## Logins de teste

| Papel | E-mail | Senha |
|---|---|---|
| Gestor | `gestor@sscapitalprime.teste` | `gestor123` |
| Administrativo | `admin@sscapitalprime.teste` | `admin123` |
| Vendedor | `vendedor@sscapitalprime.teste` | `vendedor123` |

São senhas de teste, públicas de propósito. Nunca reutilizar no CRM oficial.

## O que tem nesta versão

- **Painel**: total vendido no mês x meta da empresa (só vendas aprovadas), cotas, fila do administrativo, líder do mês, leads por etapa.
- **Gamificação**: Top 3 do Ciclo (2º à esquerda, 1º no centro, 3º à direita no notebook; empilhado no celular) e Top 5, por valor em R$, com cotas (1 contrato = 1 cota). Sem "pts".
- **Leads**: cadastrar/listar, etapa, segmento, crédito em formato brasileiro (300.000,00), captação, vendedor responsável.
- **Vendas**: registrar venda vinculada a um lead; nasce **aguardando administrativo**.
- **Administrativo**: fila de conferência, aprovar/devolver com motivo; só a aprovada conta no ranking/painel.
- **Equipe**: vendedores, equipes e metas; gestor altera meta e cadastra vendedor de teste.
- Visual preto/dourado SS Capital Prime, responsivo, barra de abas fixa embaixo no celular.

## Rodar localmente

```bash
node server.js        # ou: npm start
# abrir http://localhost:3000  (PORT pode ser definida no ambiente)
```

## Deploy no Render (Web Service gratuito)

O Render **não tem upload de arquivos/ZIP**. As formas de publicar são:
repositório Git conectado (GitHub/GitLab/Bitbucket), **URL de repositório Git público**
(sem conectar conta) ou imagem Docker pré-construída pública.
Como o código precisa estar hospedado em algum lugar, o caminho mais simples é:

1. Criar uma conta gratuita no **GitHub** (se ainda não tiver) e um repositório
   **público** novo, ex.: `crm-ss-capital-prime-teste`.
2. Subir os arquivos desta pasta para o repositório (pela própria página do GitHub:
   *Add file → Upload files*): `server.js`, `index.html`, `package.json`, `README.md`
   (o `data.json` NÃO deve subir; ele é gerado sozinho).
   - Atenção: repositório público = código visível para qualquer pessoa.
     Esta versão de teste não tem nenhum dado real nem segredo, então é aceitável
     só para o teste. O CRM oficial nunca deve ir para repositório público.
3. No Render: **New → Web Service**.
4. Em *Source Code*, escolher **Public Git Repository** e colar a URL do repositório
   (não precisa conectar a conta do GitHub ao Render). Alternativa: conectar o GitHub
   e selecionar o repositório (habilita deploy automático a cada alteração).
5. Preencher:
   - **Name**: `crm-ss-capital-prime-teste` (vira o endereço `...onrender.com`)
   - **Language/Runtime**: Node
   - **Branch**: `main`
   - **Build Command**: deixar vazio (ou `echo ok`) — não há dependências
   - **Start Command**: `npm start`
   - **Instance Type / Plan**: **Free**
6. **Deploy Web Service** e aguardar. O link público aparece no topo do serviço
   (`https://crm-ss-capital-prime-teste.onrender.com` ou similar).
7. Mandar o link + logins de teste para os vendedores, reforçando: **só dados inventados**.

Observações do plano gratuito:
- Dorme após ~15 min sem acesso; o primeiro clique pode demorar ~1 min.
- Sem disco persistente: dados de teste podem sumir em redeploy/restart (esperado).
- Deploy por URL pública/manual não atualiza sozinho quando o código muda:
  usar **Manual Deploy → Deploy latest commit** no painel do Render.
- Alternativa com Docker: o `Dockerfile` incluído permite gerar uma imagem e publicar
  num registro público (ex.: Docker Hub, que também exige conta) e usar
  *Existing Image* no Render. Para este teste, o repositório público é mais simples.

Fontes (consultadas em 2026-12-11): documentação do Render —
https://render.com/docs/web-services e https://render.com/docs/deploying-an-image
