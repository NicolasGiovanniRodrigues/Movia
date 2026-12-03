# Movia

Use Python, Flask, Flask-Bcrypt, fdb e Firebird 4. Com o Firebird em execução e a biblioteca cliente instalada, abra o terminal na pasta do projeto:

```text
python -m pip install Flask Flask-Bcrypt fdb
python main.py
```

Abra http://127.0.0.1:5000 no navegador. O banco incluído em `banco/MOVIA.FDB` já tem o esquema atualizado. Se o seu servidor Firebird usa outra senha ou outro caminho de banco, configure `MOVIA_DB_PASSWORD` e `MOVIA_DB_PATH`. Para um servidor em outro endereço use também `MOVIA_DB_HOST`. O serviço do Firebird precisa ter acesso ao caminho do banco.

## Primeira conta administrativa

Cadastre sua conta pelo formulário e confirme o e-mail escolhido. No Firebird, altere o perfil dessa conta usando o seu e-mail de cadastro na condição:

```sql
UPDATE USUARIOS
SET TIPO_USUARIO = 'Administrador'
WHERE LOWER(EMAIL) = 'seu-email@exemplo.com';
COMMIT;
```

Entre novamente para acessar “Modalidades”. Cadastre modalidades, professores e aulas por essa área. A conta criada pelo cadastro público sempre começa como aluno.

## Banco de uma versão anterior

Se for usar outra cópia, faça backup e rode `banco/atualizar.sql` uma vez na cópia anterior. A alteração acrescenta a sala da aula e a relação entre professores e especialidades. O arquivo incluído neste ZIP já recebeu essa alteração.
