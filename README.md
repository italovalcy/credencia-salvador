# App Didática Credencia Salvador

O app Credencia Salvador é um aplicativo Flask para ensino de mecanismos simples de autenticação web com 2FA, autorização e registro de acesso, que funciona como instância descartável por aluno na plataforma HackInSDN ou via Docker. Inclui Bootstrap local, SQLite e Gunicorn. O app usa dados fictícios e uma rede de laboratório isolada. As senhas iniciais são públicas e o perfil administrativo é acessível a cada aluno. Não coloque informações pessoais nem exponha o serviço à internet.

## Instalar sem internet

Pré-requisitos da máquina que hospeda o laboratório: Linux amd64 com Docker e Compose v2 instalados, ou Docker Desktop com suporte a essa arquitetura. Fornecemos uma imagem docker pré-instalada e pronta para uso. Você também pode fazer o build local:

```sh
docker build -t credencia-salvador:1 .
docker compose -p credencia01 up -d
docker compose -p credencia01 ps
```

Abra http://127.0.0.1:8000 e permita pop-ups e cookies. A rota /health retorna ok. A rede entre aluno e servidor precisa estar disponível, mesmo sem internet. Nenhuma CDN é usada. O navegador precisa executar JavaScript. Use a URL raiz do portal em uma aba própria se o navegador integrado restringir formulários, cookies ou pop-ups.

Para o segundo aluno na mesma máquina

```sh
PORT=8001 docker compose -p credencia02 up -d
```

Varie o nome do projeto e a porta a cada aluno. Cada projeto cria um contêiner e um volume exclusivo com SQLite e chave aleatória em /data. Nunca compartilhe esse volume. O acesso padrão é local. Para um servidor remoto, defina BIND com o IP interno da interface de laboratório e restrinja cada aluno à sua instância na rede do HackInSDN. Alternativamente, publique a raiz de cada instância por um proxy HTTPS com hostname exclusivo e SECURE=1. Portas diferentes sozinhas não controlam acesso à rede. Use relógios sincronizados para TOTP.

## Ciclo da aula

- Parar preservando a base: `docker compose -p credencia01 down`.
- Retomar: `docker compose -p credencia01 up -d`. Repita as variáveis de porta e endereço ao recriar.
- Para uma nova turma, use novos nomes de projeto. Se quiser descartar todos os dados de uma instância, confira o nome antes de executar `docker compose -p credencia01 down -v`. A exclusão do volume é irreversível. Recrie para gerar uma base limpa.
- Remova do aplicativo real as entradas de teste depois da atividade. Desativar ou redefinir MFA invalida o vínculo. Se perder o acesso ao admin, use uma instância nova.

## Desenvolvimento e testes

Com internet apenas na preparação, reconstrua com `docker build --platform linux/amd64 -t credencia-salvador:1 .` e exporte com `docker save -o ../Credencia-linux-amd64.tar credencia-salvador:1`. Para ARM nativo, use linux/arm64 na construção e ajuste platform no Compose. Para desenvolvimento com Python 3.13, use ambiente virtual, instale requirements.txt e rode `flask --app app run`. O banco local fica em data/. Não distribua diretórios com dados de aula.

Para testar, basta exercutar sem montar o volume dos alunos

```sh
docker run --rm --network none --platform linux/amd64 credencia-salvador:1 python test_portal.py
```

Os testes usam base temporária, relógio controlado em cenários específicos e dispensam CSRF apenas no processo de teste. O servidor normal usa Flask-WTF. A sessão autenticada expira em duas horas. O desafio de login tem prazo de 90 segundos. A confirmação de TOTP consome o intervalo de 30 segundos. O vínculo do celular é solicitado com senha, dura dois minutos até ser consumido e permanece em cookie separado após a saída. O autenticador virtual representa um dispositivo com acesso ao mesmo navegador. Apenas o QR real permite usar um aparelho fisicamente separado. Proteja o volume inteiro, que também contém a chave dos segredos TOTP.
