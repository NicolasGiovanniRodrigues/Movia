# IMPORTAÇÕES
import fdb
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_bcrypt import generate_password_hash, check_password_hash

app = Flask(__name__)

# CONEXÃO COM O BANCO
host = "localhost"
database = r"banco/MOVIA.FDB"
user = "SYSDBA"
password = "sysdba"

con = fdb.connect(
    host=host,
    database=database,
    user=user,
    password=password,
    charset="UTF8"
)


# VERIFICAÇÃO DE SENHA FORTE
def senha_forte(senha):
    if len(senha) < 8 or len(senha.encode("utf-8")) > 72:
        return False

    if " " in senha:
        return False

    tem_maiuscula = False
    tem_minuscula = False
    tem_numero = False
    tem_especial = False

    for caractere in senha:
        if caractere >= "A" and caractere <= "Z":
            tem_maiuscula = True
        elif caractere >= "a" and caractere <= "z":
            tem_minuscula = True
        elif caractere >= "0" and caractere <= "9":
            tem_numero = True
        elif caractere in "!@#$%&*_-":
            tem_especial = True

    return tem_maiuscula and tem_minuscula and tem_numero and tem_especial


# VERIFICAÇÃO DA SESSÃO (LOGIN E BLOQUEIO)
def sessao_valida():
    if "id_usuario" not in session:
        flash("Faça login para continuar.", "erro")
        return False

    cursor = con.cursor()

    try:
        cursor.execute(
            "SELECT ATIVO, TENTATIVAS, TIPO_USUARIO FROM USUARIOS WHERE ID_USUARIO = ?",
            (session["id_usuario"],)
        )
        usuario = cursor.fetchone()
    finally:
        cursor.close()
        con.rollback()

    # Usuário removido ou bloqueado perde o acesso na hora
    if not usuario or usuario[0] == 0 or (usuario[1] or 0) >= 3:
        session.clear()
        flash("Sua conta está bloqueada.", "erro")
        return False

    session["tipo"] = usuario[2].strip().lower()
    return True


# ROTAS
@app.route("/")
def index():
    return render_template("index.html")


# INÍCIO (PROTEGIDA)
@app.route("/inicio")
def inicio():
    if not sessao_valida():
        return redirect(url_for("login"))

    return render_template(
        "inicio.html",
        usuario=session["usuario"],
        id_usuario=session["id_usuario"]
    )


# MEU PERFIL (PROTEGIDA)
@app.route("/perfil")
def perfil():
    if not sessao_valida():
        return redirect(url_for("login"))

    cursor = con.cursor()

    try:
        cursor.execute(
            """
            SELECT NOME, EMAIL, TELEFONE, TIPO_USUARIO, ATIVO
            FROM USUARIOS
            WHERE ID_USUARIO = ?
            """,
            (session["id_usuario"],)
        )

        usuario = cursor.fetchone()

        return render_template(
            "perfil.html",
            usuario=usuario,
            id_usuario=session["id_usuario"]
        )

    finally:
        cursor.close()
        con.rollback()


# CADASTRO DE ALUNO
@app.route("/cadastro", methods=["GET", "POST"])
def cadastrar_aluno():
    if request.method == "POST":
        nome = request.form["nome"].strip()
        email = request.form["email"].strip().lower()
        telefone = request.form["telefone"].strip()
        senha = request.form["senha"]
        confirmar_senha = request.form["confirmar_senha"]

        if not nome:
            flash("Preencha o nome completo.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        if "@" not in email or len(email) > 100:
            flash("Informe um e-mail válido.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        if not telefone:
            flash("Preencha o telefone.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        if not telefone.isdigit():
            flash("O telefone deve conter apenas números.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        if not senha or not confirmar_senha:
            flash("Preencha os dois campos de senha.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        if senha != confirmar_senha:
            flash("As senhas não são iguais.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        if not senha_forte(senha):
            flash(
                "A senha precisa ter pelo menos 8 caracteres, letra maiúscula, "
                "minúscula, número, símbolo (!@#$%&*_-) e não pode ter espaços.",
                "erro"
            )
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        cursor = con.cursor()

        try:
            cursor.execute(
                "SELECT ID_USUARIO FROM USUARIOS WHERE LOWER(EMAIL) = ?",
                (email,)
            )

            if cursor.fetchone():
                flash("Este e-mail já está cadastrado.", "erro")
                return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

            senha_hash = generate_password_hash(senha).decode("utf-8")

            cursor.execute(
                """
                INSERT INTO USUARIOS
                (NOME, EMAIL, TELEFONE, SENHA, TIPO_USUARIO)
                VALUES (?, ?, ?, ?, ?)
                """,
                (nome, email, telefone, senha_hash, "Aluno")
            )

            con.commit()
            session["cadastro_email"] = email
            return redirect(url_for("cadastro_concluido"))

        except fdb.DatabaseError:
            con.rollback()
            flash("Não foi possível concluir a operação. Confira os dados e tente novamente.", "erro")
            return render_template("cadastro.html", dados=(nome, email, telefone), revisar=True)

        finally:
            cursor.close()
            con.rollback()

    return render_template("cadastro.html")


@app.route("/cadastro-concluido")
def cadastro_concluido():
    return render_template("cadastro_concluido.html", email=session.pop("cadastro_email", ""))


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    # Quem já está logado vai direto para o início
    if request.method == "GET" and "id_usuario" in session:
        return redirect(url_for("inicio"))

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        senha = request.form["senha"]

        cursor = con.cursor()

        try:
            cursor.execute(
                """
                SELECT ID_USUARIO, NOME, SENHA, ATIVO, TENTATIVAS
                FROM USUARIOS
                WHERE LOWER(EMAIL) = ?
                """,
                (email,)
            )

            usuario = cursor.fetchone()

            # Mensagem genérica para não revelar se o e-mail existe
            if usuario is None:
                flash("E-mail ou senha incorretos.", "erro")
                return render_template("login.html", email=email)

            id_usuario = usuario[0]
            nome = usuario[1]
            senha_hash = usuario[2]
            ativo = usuario[3]
            tentativas = usuario[4] or 0

            if tentativas >= 3:
                flash("Usuário bloqueado após 3 tentativas.", "erro")
                return render_template("login.html", email=email)

            if ativo == 0:
                flash("Este usuário está inativo.", "erro")
                return render_template("login.html", email=email)

            if len(senha.encode("utf-8")) <= 72 and check_password_hash(senha_hash, senha):
                cursor.execute(
                    "UPDATE USUARIOS SET TENTATIVAS = 0 WHERE ID_USUARIO = ?",
                    (id_usuario,)
                )
                con.commit()

                session.clear()
                session["id_usuario"] = id_usuario
                session["usuario"] = nome
                return redirect(url_for("inicio"))

            tentativas += 1

            if tentativas >= 3:
                cursor.execute(
                    """
                    UPDATE USUARIOS
                    SET TENTATIVAS = ?, ATIVO = 0
                    WHERE ID_USUARIO = ?
                    """,
                    (tentativas, id_usuario)
                )
                con.commit()

                flash(
                    "Senha incorreta. Usuário bloqueado após 3 tentativas.",
                    "erro"
                )
            else:
                cursor.execute(
                    "UPDATE USUARIOS SET TENTATIVAS = ? WHERE ID_USUARIO = ?",
                    (tentativas, id_usuario)
                )
                con.commit()

                restantes = 3 - tentativas
                flash(
                    f"E-mail ou senha incorretos. Restam {restantes} tentativa(s).",
                    "erro"
                )

            return render_template("login.html", email=email)

        except fdb.DatabaseError:
            con.rollback()
            flash("Não foi possível concluir a operação. Confira os dados e tente novamente.", "erro")
            return render_template("login.html", email=email)

        finally:
            cursor.close()
            con.rollback()

    return render_template("login.html", email="")


# LOGOUT
@app.route("/logout")
def logout():
    if not sessao_valida():
        return redirect(url_for("login"))
    session.clear()
    return render_template("login.html", encerrada=True)


# EDITAR USUÁRIO (PROTEGIDA)
@app.route("/editar/<int:id>", methods=["GET", "POST"])
def editar_usuario(id):
    if not sessao_valida():
        return redirect(url_for("login"))

    # O usuário só pode editar a própria conta
    if id != session["id_usuario"]:
        flash("Você não pode editar outro usuário.", "erro")
        return redirect(url_for("inicio"))

    cursor = con.cursor()

    try:
        cursor.execute(
            """
            SELECT ID_USUARIO, NOME, EMAIL, TELEFONE
            FROM USUARIOS
            WHERE ID_USUARIO = ?
            """,
            (id,)
        )

        usuario = cursor.fetchone()

        if not usuario:
            flash("Usuário não encontrado.", "erro")
            return redirect(url_for("inicio"))

        if request.method == "POST":
            nome = request.form["nome"].strip()
            email = request.form["email"].strip().lower()
            telefone = request.form["telefone"].strip()

            if not nome:
                flash("O nome não pode estar vazio.", "erro")
                return render_template("editar_usuario.html", usuario=(id, nome, email, telefone), revisar=True)

            if not email:
                flash("O e-mail não pode estar vazio.", "erro")
                return render_template("editar_usuario.html", usuario=(id, nome, email, telefone), revisar=True)

            if not telefone.isdigit():
                flash("O telefone deve conter apenas números.", "erro")
                return render_template("editar_usuario.html", usuario=(id, nome, email, telefone), revisar=True)

            cursor.execute(
                """
                SELECT ID_USUARIO
                FROM USUARIOS
                WHERE LOWER(EMAIL) = ? AND ID_USUARIO <> ?
                """,
                (email, id)
            )

            if cursor.fetchone():
                flash("Este e-mail já está cadastrado.", "erro")
                return render_template("editar_usuario.html", usuario=(id, nome, email, telefone), revisar=True)

            cursor.execute(
                """
                UPDATE USUARIOS
                SET NOME = ?, EMAIL = ?, TELEFONE = ?
                WHERE ID_USUARIO = ?
                """,
                (nome, email, telefone, id)
            )

            con.commit()

            session["usuario"] = nome
            session["resultado"] = ["Dados atualizados", "Dados atualizados com sucesso.", "perfil", "Meu perfil"]
            return redirect(url_for("operacao_concluida"))

        return render_template("editar_usuario.html", usuario=usuario)

    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível concluir a operação. Confira os dados e tente novamente.", "erro")
        return redirect(url_for("perfil"))

    finally:
        cursor.close()
        con.rollback()


# ALTERAR SENHA (PROTEGIDA)
@app.route("/alterar_senha", methods=["GET", "POST"])
def alterar_senha():
    if not sessao_valida():
        return redirect(url_for("login"))

    if request.method == "POST":
        senha_atual = request.form["senha_atual"]
        nova_senha = request.form["nova_senha"]
        confirmar_senha = request.form["confirmar_senha"]

        cursor = con.cursor()

        try:
            cursor.execute(
                "SELECT SENHA FROM USUARIOS WHERE ID_USUARIO = ?",
                (session["id_usuario"],)
            )

            usuario = cursor.fetchone()

            if not usuario:
                session.clear()
                flash("Usuário não encontrado.", "erro")
                return redirect(url_for("login"))

            senha_hash_atual = usuario[0]

            if len(senha_atual.encode("utf-8")) > 72 or not check_password_hash(senha_hash_atual, senha_atual):
                flash("Senha atual incorreta.", "erro")
                return redirect(url_for("alterar_senha"))

            if nova_senha != confirmar_senha:
                flash("As senhas não são iguais.", "erro")
                return redirect(url_for("alterar_senha"))

            if not senha_forte(nova_senha):
                flash(
                    "A nova senha precisa ter pelo menos 8 caracteres, letra maiúscula, "
                    "minúscula, número, símbolo (!@#$%&*_-) e não pode ter espaços.",
                    "erro"
                )
                return redirect(url_for("alterar_senha"))

            if check_password_hash(senha_hash_atual, nova_senha):
                flash("Utilize uma senha diferente da atual.", "erro")
                return redirect(url_for("alterar_senha"))

            # Impede reutilizar as 3 últimas senhas
            cursor.execute(
                """
                SELECT FIRST 3 SENHA
                FROM HISTORICO_SENHA
                WHERE ID_USUARIO = ?
                ORDER BY ID_HISTORICO DESC
                """,
                (session["id_usuario"],)
            )

            for senha_antiga in cursor.fetchall():
                if check_password_hash(senha_antiga[0], nova_senha):
                    flash("Você não pode reutilizar suas 3 últimas senhas.", "erro")
                    return redirect(url_for("alterar_senha"))

            senha_hash = generate_password_hash(nova_senha).decode("utf-8")

            # Guarda a senha anterior no histórico
            cursor.execute(
                "INSERT INTO HISTORICO_SENHA (ID_USUARIO, SENHA) VALUES (?, ?)",
                (session["id_usuario"], senha_hash_atual)
            )

            cursor.execute(
                "UPDATE USUARIOS SET SENHA = ? WHERE ID_USUARIO = ?",
                (senha_hash, session["id_usuario"])
            )

            con.commit()

            session["resultado"] = ["Senha alterada", "Senha alterada com sucesso.", "perfil", "Meu perfil"]
            return redirect(url_for("operacao_concluida"))

        except fdb.DatabaseError:
            con.rollback()
            flash("Não foi possível concluir a operação. Confira os dados e tente novamente.", "erro")
            return redirect(url_for("alterar_senha"))

        finally:
            cursor.close()
            con.rollback()

    return render_template("alterar_senha.html")




# PERMISSÕES DAS ÁREAS
def acesso_permitido(tipo):
    if not sessao_valida():
        return False
    if session["tipo"] == tipo or (tipo == "administrador" and session["tipo"] == "admin"):
        return True
    flash("Você não tem acesso a esta área.", "erro")
    return False


# CONSULTA DA GRADE E OCUPAÇÃO
def buscar_aulas(cursor, filtro, parametros):
    cursor.execute("""
        SELECT A.ID_AULA, M.NOME, U.NOME, A.DATA_AULA, A.HORA_INICIO,
               A.HORA_TERMINO, A.CAPACIDADE, COUNT(I.ID_INSCRICAO),
               A.CAPACIDADE - COUNT(I.ID_INSCRICAO), M.DESCRICAO, A.SALA
        FROM AULAS A
        INNER JOIN MODALIDADES M ON M.ID_MODALIDADE = A.ID_MODALIDADE
        INNER JOIN USUARIOS U ON U.ID_USUARIO = A.ID_PROFESSOR
        LEFT JOIN INSCRICOES I ON I.ID_AULA = A.ID_AULA
        """ + filtro + """
        GROUP BY A.ID_AULA, M.NOME, U.NOME, A.DATA_AULA, A.HORA_INICIO,
                 A.HORA_TERMINO, A.CAPACIDADE, M.DESCRICAO, A.SALA
        ORDER BY A.DATA_AULA, A.HORA_INICIO
        """, parametros)
    return cursor.fetchall()


def data_valida(valor):
    if len(valor) != 10 or valor[4] != "-" or valor[7] != "-":
        return False
    ano, mes, dia = valor[:4], valor[5:7], valor[8:]
    if not (ano + mes + dia).isascii() or not (ano + mes + dia).isdigit():
        return False
    ano, mes, dia = int(ano), int(mes), int(dia)
    if not (2 <= ano <= 9998 and 1 <= mes <= 12):
        return False
    dias = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if ano % 400 == 0 or (ano % 4 == 0 and ano % 100 != 0):
        dias[1] = 29
    return 1 <= dia <= dias[mes - 1]


def horario_valido(valor):
    if len(valor) != 5 or valor[2] != ":":
        return False
    hora, minuto = valor[:2], valor[3:]
    numeros = hora + minuto
    return numeros.isascii() and numeros.isdigit() and int(hora) < 24 and int(minuto) < 60


@app.route("/grade")
def aluno_aulas():
    if not acesso_permitido("aluno"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        semana = request.args.get("semana")
        if semana and not data_valida(semana):
            return redirect(url_for("aluno_aulas"))
        if semana:
            cursor.execute("SELECT CAST(? AS DATE) FROM RDB$DATABASE", (semana,))
        else:
            cursor.execute("SELECT CURRENT_DATE FROM RDB$DATABASE")
        dia = cursor.fetchone()[0]

        # O Firebird devolve 0 para domingo e 1 para segunda-feira.
        cursor.execute("SELECT EXTRACT(WEEKDAY FROM CAST(? AS DATE)) FROM RDB$DATABASE", (dia,))
        dias_desde_segunda = (cursor.fetchone()[0] + 6) % 7
        cursor.execute("""
            SELECT CAST(? AS DATE) - CAST(? AS INTEGER), CAST(? AS DATE) + CAST(? AS INTEGER),
                   CAST(? AS DATE) - CAST(? AS INTEGER), CAST(? AS DATE) + CAST(? AS INTEGER)
            FROM RDB$DATABASE
            """, (dia, dias_desde_segunda, dia, 6 - dias_desde_segunda,
                  dia, dias_desde_segunda + 7, dia, 7 - dias_desde_segunda))
        inicio, fim, anterior, proxima = cursor.fetchone()
        modalidade = request.args.get("modalidade", type=int)
        vagas = request.args.get("vagas") == "sim"
        filtro = "WHERE A.DATA_AULA BETWEEN ? AND ?"
        parametros = (inicio, fim)
        if modalidade:
            filtro += " AND A.ID_MODALIDADE = ?"
            parametros += (modalidade,)
        aulas = buscar_aulas(cursor, filtro, parametros)
        if vagas:
            aulas = [aula for aula in aulas if aula[8] > 0]
        cursor.execute("SELECT ID_MODALIDADE, NOME FROM MODALIDADES WHERE ATIVA = 'S' ORDER BY NOME")
        return render_template("aluno_aulas.html", aulas=aulas, modalidades=cursor.fetchall(),
                               inicio=inicio, fim=fim, anterior=anterior,
                               proxima=proxima, modalidade=modalidade, vagas=vagas)
    finally:
        cursor.close()
        con.rollback()


@app.route("/minhas-aulas")
def aluno_inscricoes():
    if not acesso_permitido("aluno"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        aulas = buscar_aulas(cursor, """
            INNER JOIN INSCRICOES R ON R.ID_AULA = A.ID_AULA
            WHERE R.ID_ALUNO = ? AND A.DATA_AULA >= CURRENT_DATE
            """, (session["id_usuario"],))
        return render_template("aluno_inscricoes.html", aulas=aulas)
    finally:
        cursor.close()
        con.rollback()


@app.route("/grade/<int:id>", methods=["GET", "POST"])
def detalhe_aluno(id):
    if not acesso_permitido("aluno"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        aulas = buscar_aulas(cursor, "WHERE A.ID_AULA = ?", (id,))
        if not aulas:
            return redirect(url_for("aluno_aulas"))
        aula = aulas[0]
        cursor.execute("SELECT ID_INSCRICAO FROM INSCRICOES WHERE ID_AULA = ? AND ID_ALUNO = ?",
                       (id, session["id_usuario"]))
        inscrito = cursor.fetchone()
        cursor.execute("SELECT CURRENT_DATE FROM RDB$DATABASE")
        hoje = cursor.fetchone()[0]
        if request.method == "POST" and not inscrito and aula[8] > 0 and aula[3] >= hoje:
            cursor.execute("INSERT INTO INSCRICOES (ID_AULA, ID_ALUNO) VALUES (?, ?)",
                           (id, session["id_usuario"]))
            con.commit()
            flash("Inscrição confirmada. Sua vaga está garantida.", "sucesso")
            return redirect(url_for("detalhe_aluno", id=id))
        return render_template("aluno_aulas.html", aula=aula, inscrito=inscrito, hoje=hoje)
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível confirmar a inscrição. Confira a turma e tente novamente.", "erro")
        return redirect(url_for("aluno_aulas"))
    finally:
        cursor.close()
        con.rollback()


@app.route("/minhas-aulas/<int:id>/cancelar", methods=["GET", "POST"])
def cancelar_inscricao(id):
    if not acesso_permitido("aluno"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        aulas = buscar_aulas(cursor, """
            INNER JOIN INSCRICOES R ON R.ID_AULA = A.ID_AULA
            WHERE R.ID_ALUNO = ? AND A.ID_AULA = ?
            """, (session["id_usuario"], id))
        if not aulas:
            return redirect(url_for("aluno_inscricoes"))
        if request.method == "POST":
            cursor.execute("DELETE FROM INSCRICOES WHERE ID_AULA = ? AND ID_ALUNO = ?",
                           (id, session["id_usuario"]))
            con.commit()
            flash("Inscrição cancelada com sucesso.", "sucesso")
            return redirect(url_for("aluno_inscricoes"))
        return render_template("aluno_inscricoes.html", aula=aulas[0])
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível cancelar a inscrição.", "erro")
        return redirect(url_for("aluno_inscricoes"))
    finally:
        cursor.close()
        con.rollback()


@app.route("/professor/aulas")
@app.route("/professor/aulas/<int:id>")
def professor_aulas(id=None):
    if not acesso_permitido("professor"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        if id is None:
            aulas = buscar_aulas(cursor, "WHERE A.ID_PROFESSOR = ?", (session["id_usuario"],))
            return render_template("professor_aulas.html", aulas=aulas)
        aulas = buscar_aulas(cursor, "WHERE A.ID_PROFESSOR = ? AND A.ID_AULA = ?",
                            (session["id_usuario"], id))
        if not aulas:
            return redirect(url_for("professor_aulas"))
        return render_template("professor_aulas.html", aula=aulas[0])
    finally:
        cursor.close()
        con.rollback()


@app.route("/professor/aulas/<int:id>/inscritos")
def alunos_inscritos(id):
    if not acesso_permitido("professor"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        aulas = buscar_aulas(cursor, "WHERE A.ID_PROFESSOR = ? AND A.ID_AULA = ?",
                            (session["id_usuario"], id))
        if not aulas:
            return redirect(url_for("professor_aulas"))
        cursor.execute("""
            SELECT U.NOME, U.EMAIL FROM INSCRICOES I
            INNER JOIN USUARIOS U ON U.ID_USUARIO = I.ID_ALUNO
            WHERE I.ID_AULA = ? ORDER BY U.NOME
            """, (id,))
        return render_template("alunos_inscritos.html", aula=aulas[0], alunos=cursor.fetchall())
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/modalidades")
def gerenciar_modalidades():
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        cursor.execute("""
            SELECT M.ID_MODALIDADE, M.NOME, M.DESCRICAO, M.ATIVA, COUNT(A.ID_AULA)
            FROM MODALIDADES M LEFT JOIN AULAS A ON A.ID_MODALIDADE = M.ID_MODALIDADE
            GROUP BY M.ID_MODALIDADE, M.NOME, M.DESCRICAO, M.ATIVA ORDER BY M.NOME
            """)
        return render_template("gerenciar_modalidades.html", modalidades=cursor.fetchall())
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/modalidades/cadastrar", methods=["GET", "POST"])
@app.route("/administrador/modalidades/<int:id>/editar", methods=["GET", "POST"])
def formulario_modalidade(id=None):
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        dados = ("", "", "S")
        if id is not None:
            cursor.execute("SELECT NOME, DESCRICAO, ATIVA FROM MODALIDADES WHERE ID_MODALIDADE = ?", (id,))
            dados = cursor.fetchone()
            if not dados:
                return redirect(url_for("gerenciar_modalidades"))
        if request.method == "POST":
            dados = (request.form["nome"].strip(), request.form["descricao"].strip(), request.form["ativa"])
            cursor.execute("SELECT ID_MODALIDADE FROM MODALIDADES WHERE UPPER(NOME) = UPPER(?) AND ID_MODALIDADE <> ?",
                           (dados[0], id or 0))
            if cursor.fetchone():
                flash("Modalidade já cadastrada.", "erro")
            elif not dados[0] or not dados[1] or dados[2] not in ("S", "N"):
                flash("Preencha o nome, a descrição e o status.", "erro")
            else:
                if id is None:
                    cursor.execute("INSERT INTO MODALIDADES (NOME, DESCRICAO, ATIVA) VALUES (?, ?, ?)", dados)
                else:
                    cursor.execute("UPDATE MODALIDADES SET NOME = ?, DESCRICAO = ?, ATIVA = ? WHERE ID_MODALIDADE = ?", dados + (id,))
                con.commit()
                session["resultado"] = ["Modalidade salva", "Modalidade salva com sucesso.", "gerenciar_modalidades", "Ver modalidades"]
                return redirect(url_for("operacao_concluida"))
        return render_template("gerenciar_modalidades.html", formulario=True, id=id, dados=dados)
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível salvar a modalidade.", "erro")
        return render_template("gerenciar_modalidades.html", formulario=True, id=id, dados=dados)
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/modalidades/<int:id>/excluir", methods=["GET", "POST"])
def excluir_modalidade(id):
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        cursor.execute("SELECT NOME, DESCRICAO FROM MODALIDADES WHERE ID_MODALIDADE = ?", (id,))
        dados = cursor.fetchone()
        if not dados:
            return redirect(url_for("gerenciar_modalidades"))
        cursor.execute("SELECT COUNT(*) FROM AULAS WHERE ID_MODALIDADE = ?", (id,))
        vinculos = cursor.fetchone()[0]
        if request.method == "POST":
            if vinculos:
                flash("A modalidade possui aulas vinculadas.", "erro")
            else:
                cursor.execute("DELETE FROM PROFESSOR_MODALIDADES WHERE ID_MODALIDADE = ?", (id,))
                cursor.execute("DELETE FROM MODALIDADES WHERE ID_MODALIDADE = ?", (id,))
                con.commit()
                flash("Modalidade excluída com sucesso.", "sucesso")
                return redirect(url_for("gerenciar_modalidades"))
        return render_template("gerenciar_modalidades.html", excluir=True, id=id, dados=dados, vinculos=vinculos)
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível excluir a modalidade. Confira os vínculos.", "erro")
        return redirect(url_for("gerenciar_modalidades"))
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/aulas")
def gerenciar_aulas():
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        aulas = buscar_aulas(cursor, "", ())
        return render_template("gerenciar_aulas.html", aulas=aulas)
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/aulas/cadastrar", methods=["GET", "POST"])
@app.route("/administrador/aulas/<int:id>/editar", methods=["GET", "POST"])
def formulario_aula(id=None):
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        dados = ("", "", "", "", "", "", "")
        if id is not None:
            cursor.execute("""
                SELECT ID_MODALIDADE, ID_PROFESSOR, DATA_AULA, HORA_INICIO, HORA_TERMINO, CAPACIDADE, SALA
                FROM AULAS WHERE ID_AULA = ?
                """, (id,))
            dados = cursor.fetchone()
            if not dados:
                return redirect(url_for("gerenciar_aulas"))
        cursor.execute("SELECT ID_MODALIDADE, NOME FROM MODALIDADES WHERE ATIVA = 'S' ORDER BY NOME")
        modalidades = cursor.fetchall()
        cursor.execute("""SELECT ID_USUARIO, NOME FROM USUARIOS
            WHERE UPPER(TIPO_USUARIO) = 'PROFESSOR' AND ATIVO = 1 ORDER BY NOME""")
        professores = cursor.fetchall()
        if request.method == "POST":
            mod = request.form["modalidade"]
            prof = request.form["professor"]
            dados = (mod, prof, request.form["data"], request.form["inicio"],
                     request.form["termino"], request.form["capacidade"], request.form.get("sala", "").strip())
            erro = ""
            if mod not in [str(item[0]) for item in modalidades]:
                erro = "Selecione uma modalidade cadastrada e ativa."
            elif prof not in [str(item[0]) for item in professores]:
                erro = "Instrutor não permitido. Selecione um professor ativo."
            elif len(dados[6]) > 100:
                erro = "A sala deve ter até 100 caracteres."
            elif not dados[5].isascii() or not dados[5].isdigit() or len(dados[5]) > 10 or not 0 < int(dados[5]) <= 2147483647:
                erro = "Capacidade inválida. Digite um número inteiro maior que zero."
            elif not data_valida(dados[2]) or not horario_valido(dados[3]) or not horario_valido(dados[4]):
                erro = "Informe uma data e horários válidos."
            elif dados[4] <= dados[3]:
                erro = "Horário final inválido. O término deve ser posterior ao início."
            else:
                cursor.execute("""
                    SELECT CAST(? AS DATE), CAST(? AS TIME), CAST(? AS TIME)
                    FROM RDB$DATABASE
                    """, (dados[2], dados[3], dados[4]))
                dia, inicio, termino = cursor.fetchone()
            if not erro:
                cursor.execute("""
                    SELECT ID_MODALIDADE, HORA_INICIO FROM AULAS
                    WHERE ID_PROFESSOR = ? AND DATA_AULA = ? AND ID_AULA <> ?
                      AND HORA_INICIO < ? AND HORA_TERMINO > ?
                    """, (int(prof), dia, id or 0, termino, inicio))
                horarios = cursor.fetchall()
                for horario in horarios:
                    if horario == (int(mod), inicio):
                        erro = "Já existe uma aula desta modalidade com este instrutor no mesmo dia e horário."
                if horarios and not erro:
                    erro = "Este instrutor já tem uma aula em parte desse horário."
            if not erro and id is not None:
                cursor.execute("SELECT COUNT(*) FROM INSCRICOES WHERE ID_AULA = ?", (id,))
                if int(dados[5]) < cursor.fetchone()[0]:
                    erro = "Capacidade inválida. A turma já tem mais inscritos."
            if erro:
                flash(erro, "erro")
            else:
                valores = (int(mod), int(prof), dia, inicio, termino, int(dados[5]), dados[6] or None)
                if id is None:
                    cursor.execute("""
                        INSERT INTO AULAS (ID_MODALIDADE, ID_PROFESSOR, DATA_AULA, HORA_INICIO, HORA_TERMINO, CAPACIDADE, SALA)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """, valores)
                else:
                    cursor.execute("""
                        UPDATE AULAS SET ID_MODALIDADE = ?, ID_PROFESSOR = ?, DATA_AULA = ?,
                            HORA_INICIO = ?, HORA_TERMINO = ?, CAPACIDADE = ?, SALA = ? WHERE ID_AULA = ?
                        """, valores + (id,))
                con.commit()
                session["resultado"] = ["Aula salva", "Aula salva com sucesso.", "gerenciar_aulas", "Ver todas as aulas"]
                return redirect(url_for("operacao_concluida"))
        return render_template("gerenciar_aulas.html", formulario=True, id=id, dados=dados,
                               modalidades=modalidades, professores=professores)
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível salvar a aula. Confira os dados e horários.", "erro")
        return redirect(url_for("gerenciar_aulas"))
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/aulas/<int:id>/excluir", methods=["GET", "POST"])
def excluir_aula(id):
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        aulas = buscar_aulas(cursor, "WHERE A.ID_AULA = ?", (id,))
        if not aulas:
            return redirect(url_for("gerenciar_aulas"))
        if request.method == "POST":
            cursor.execute("DELETE FROM INSCRICOES WHERE ID_AULA = ?", (id,))
            cursor.execute("DELETE FROM AULAS WHERE ID_AULA = ?", (id,))
            con.commit()
            flash("Aula excluída com sucesso.", "sucesso")
            return redirect(url_for("gerenciar_aulas"))
        return render_template("gerenciar_aulas.html", excluir=True, aula=aulas[0])
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível excluir a aula.", "erro")
        return redirect(url_for("gerenciar_aulas"))
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/professores")
def gerenciar_professores():
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        cursor.execute("""
            SELECT ID_USUARIO, NOME, EMAIL, TELEFONE FROM USUARIOS
            WHERE UPPER(TIPO_USUARIO) = 'PROFESSOR' ORDER BY NOME
            """)
        professores = cursor.fetchall()
        especialidades = {}
        cursor.execute("""
            SELECT P.ID_PROFESSOR, M.NOME FROM PROFESSOR_MODALIDADES P
            INNER JOIN MODALIDADES M ON M.ID_MODALIDADE = P.ID_MODALIDADE
            ORDER BY M.NOME
            """)
        for professor, modalidade in cursor.fetchall():
            if professor not in especialidades:
                especialidades[professor] = []
            especialidades[professor].append(modalidade)
        return render_template("gerenciar_professores.html", professores=professores, especialidades=especialidades)
    finally:
        cursor.close()
        con.rollback()


@app.route("/administrador/professores/cadastrar", methods=["GET", "POST"])
@app.route("/administrador/professores/<int:id>/editar", methods=["GET", "POST"])
def formulario_professor(id=None):
    if not acesso_permitido("administrador"):
        return redirect(url_for("login"))
    cursor = con.cursor()
    try:
        dados = ("", "", "")
        if id is not None:
            cursor.execute("""
                SELECT NOME, EMAIL, TELEFONE FROM USUARIOS
                WHERE ID_USUARIO = ? AND UPPER(TIPO_USUARIO) = 'PROFESSOR'
                """, (id,))
            dados = cursor.fetchone()
            if not dados:
                return redirect(url_for("gerenciar_professores"))
        cursor.execute("SELECT ID_MODALIDADE, NOME FROM MODALIDADES ORDER BY NOME")
        modalidades = cursor.fetchall()
        selecionadas = []
        if id is not None:
            cursor.execute("SELECT ID_MODALIDADE FROM PROFESSOR_MODALIDADES WHERE ID_PROFESSOR = ?", (id,))
            selecionadas = [str(item[0]) for item in cursor.fetchall()]
        if request.method == "POST":
            dados = (request.form["nome"].strip(), request.form["email"].strip().lower(),
                     request.form["telefone"].strip())
            selecionadas = []
            for valor in request.form.getlist("modalidades"):
                if valor not in selecionadas:
                    selecionadas.append(valor)
            ids_modalidades = [str(item[0]) for item in modalidades]
            if any(valor not in ids_modalidades for valor in selecionadas):
                flash("Selecione modalidades cadastradas no catálogo.", "erro")
                return render_template("gerenciar_professores.html", formulario=True, id=id,
                                       dados=dados, modalidades=modalidades, selecionadas=selecionadas)
            senha = request.form.get("senha", "")
            cursor.execute("SELECT ID_USUARIO FROM USUARIOS WHERE LOWER(EMAIL) = ? AND ID_USUARIO <> ?",
                           (dados[1], id or 0))
            if cursor.fetchone():
                flash("Este e-mail já está cadastrado.", "erro")
            elif not dados[0] or "@" not in dados[1] or not dados[2].isdigit():
                flash("Preencha nome, e-mail e telefone válidos.", "erro")
            elif id is None and (not senha_forte(senha) or len(senha.encode("utf-8")) > 72):
                flash("Informe uma senha forte com maiúscula, minúscula, número e símbolo.", "erro")
            else:
                if id is None:
                    senha_hash = generate_password_hash(senha).decode("utf-8")
                    cursor.execute("""
                        INSERT INTO USUARIOS (NOME, EMAIL, TELEFONE, SENHA, TIPO_USUARIO)
                        VALUES (?, ?, ?, ?, 'Professor')
                        """, dados + (senha_hash,))
                else:
                    cursor.execute("""
                        UPDATE USUARIOS SET NOME = ?, EMAIL = ?, TELEFONE = ?
                        WHERE ID_USUARIO = ? AND UPPER(TIPO_USUARIO) = 'PROFESSOR'
                        """, dados + (id,))
                if id is None:
                    cursor.execute("SELECT ID_USUARIO FROM USUARIOS WHERE EMAIL = ?", (dados[1],))
                    id = cursor.fetchone()[0]
                cursor.execute("DELETE FROM PROFESSOR_MODALIDADES WHERE ID_PROFESSOR = ?", (id,))
                for modalidade in selecionadas:
                    cursor.execute("""
                        INSERT INTO PROFESSOR_MODALIDADES (ID_PROFESSOR, ID_MODALIDADE) VALUES (?, ?)
                        """, (id, int(modalidade)))
                con.commit()
                session["resultado"] = ["Professor salvo", "Professor salvo com sucesso.", "gerenciar_professores", "Ver professores"]
                return redirect(url_for("operacao_concluida"))
        return render_template("gerenciar_professores.html", formulario=True, id=id, dados=dados,
                               modalidades=modalidades, selecionadas=selecionadas)
    except fdb.DatabaseError:
        con.rollback()
        flash("Não foi possível salvar o professor.", "erro")
        return redirect(url_for("gerenciar_professores"))
    finally:
        cursor.close()
        con.rollback()


@app.route("/operacao-concluida")
def operacao_concluida():
    if not sessao_valida():
        return redirect(url_for("login"))
    resultado = session.pop("resultado", None)
    if not resultado:
        return redirect(url_for("inicio"))
    return render_template("operacao_concluida.html", resultado=resultado)


if __name__ == "__main__":
    chave = input("Informe uma chave secreta longa e exclusiva para esta execução: ").strip()
    while len(chave) < 32:
        chave = input("Use uma chave com pelo menos 32 caracteres: ").strip()
    app.config["SECRET_KEY"] = chave
    app.run(threaded=False)
