# IMPORTAÇÕES
import os
import secrets
from pathlib import Path
from datetime import date, time, timedelta
from functools import wraps

import click
import fdb
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, g
from flask_bcrypt import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.getenv("MOVIA_SECRET_KEY") or os.urandom(32)

@app.context_processor
def formulario_seguro():
    def token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]
    return {"csrf_token": token}


@app.before_request
def validar_formulario():
    if request.method == "POST":
        esperado = session.get("csrf", "")
        recebido = request.form.get("_csrf", "")
        if not esperado or not secrets.compare_digest(esperado.encode(), recebido.encode()):
            abort(400, "Atualize a página e envie o formulário novamente.")


def conexao():
    if "banco" not in g:
        g.banco = fdb.connect(
            host=os.getenv("MOVIA_DB_HOST", "localhost") or None,
            database=os.getenv("MOVIA_DB_PATH", str(Path(__file__).parent / "banco" / "MOVIA.FDB")),
            user=os.getenv("MOVIA_DB_USER", "SYSDBA"),
            password=os.getenv("MOVIA_DB_PASSWORD", "sysdba"),
            charset="UTF8",
            fb_library_name=os.getenv("MOVIA_FB_CLIENT") or None,
        )
    return g.banco


@app.teardown_appcontext
def fechar_banco(_erro):
    banco = g.pop("banco", None)
    if banco is not None:
        banco.close()


# VERIFICAÇÃO DE SENHA FORTE
def email_valido(email):
    usuario, separador, dominio = email.partition("@")
    return bool(separador and usuario and "." in dominio and "@" not in dominio
                and len(email) <= 100 and not any(c.isspace() for c in email))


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

    cursor = conexao().cursor()

    try:
        cursor.execute(
            "SELECT ATIVO, TENTATIVAS, TIPO_USUARIO FROM USUARIOS WHERE ID_USUARIO = ?",
            (session["id_usuario"],)
        )
        usuario = cursor.fetchone()
    finally:
        cursor.close()

    # Usuário removido ou bloqueado perde o acesso na hora
    if not usuario or usuario[0] == 0 or (usuario[1] or 0) >= 3:
        session.clear()
        flash("Sua conta está bloqueada.", "erro")
        return False

    session["area"] = normalizar_area(usuario[2])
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

    return redirect(url_for(destino_area()))


# MEU PERFIL (PROTEGIDA)
@app.route("/perfil")
def perfil():
    if not sessao_valida():
        return redirect(url_for("login"))

    cursor = conexao().cursor()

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


# CADASTRO DE ALUNO
@app.route("/cadastro", methods=["GET", "POST"])
def cadastrar_aluno():
    if request.method == "POST":
        nome = request.form["nome"].strip()
        email = request.form["email"].strip().lower()
        telefone = request.form["telefone"].strip()
        senha = request.form["senha"]
        confirmar_senha = request.form["confirmar_senha"]

        dados = {"nome": nome, "email": email, "telefone": telefone}

        if not nome or len(nome) > 100:
            flash("Preencha o nome completo.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        if not email_valido(email):
            flash("Preencha o e-mail.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        if not telefone:
            flash("Preencha o telefone.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        if not telefone.isdigit() or len(telefone) > 20:
            flash("O telefone deve conter apenas números.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        if not senha or not confirmar_senha:
            flash("Preencha os dois campos de senha.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        if senha != confirmar_senha:
            flash("As senhas não são iguais.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        if not senha_forte(senha):
            flash(
                "A senha precisa ter pelo menos 8 caracteres, letra maiúscula, "
                "minúscula, número, símbolo (!@#$%&*_-) e não pode ter espaços.",
                "erro"
            )
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        cursor = conexao().cursor()

        try:
            cursor.execute(
                "SELECT ID_USUARIO FROM USUARIOS WHERE LOWER(EMAIL) = ?",
                (email,)
            )

            if cursor.fetchone():
                flash("Este e-mail já está cadastrado.", "erro")
                return render_template("cadastro.html", dados=dados, revisar=True), 422

            senha_hash = generate_password_hash(senha).decode("utf-8")

            cursor.execute(
                """
                INSERT INTO USUARIOS
                (NOME, EMAIL, TELEFONE, SENHA, TIPO_USUARIO)
                VALUES (?, ?, ?, ?, ?)
                """,
                (nome, email, telefone, senha_hash, "Aluno")
            )

            conexao().commit()
            session["novo_aluno"] = {"nome": nome.split()[0], "email": email}
            return redirect(url_for("cadastro_concluido"))

        except Exception:
            conexao().rollback()
            app.logger.exception("Falha ao acessar o banco")
            flash("Não foi possível concluir a operação. Tente novamente.", "erro")
            return render_template("cadastro.html", dados=dados, revisar=True), 422

        finally:
            cursor.close()

    return render_template("cadastro.html")


@app.route("/cadastro-concluido")
def cadastro_concluido():
    return render_template("cadastro_concluido.html", aluno=session.pop("novo_aluno", None))


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    # Quem já está logado vai direto para o início
    if request.method == "GET" and "id_usuario" in session and sessao_valida():
        return redirect(url_for("inicio"))

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        senha = request.form["senha"]

        cursor = conexao().cursor()

        try:
            cursor.execute(
                """
                SELECT ID_USUARIO, NOME, SENHA, ATIVO, TENTATIVAS, TIPO_USUARIO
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
                conexao().commit()

                session.clear()
                session["id_usuario"] = id_usuario
                session["usuario"] = nome
                session["area"] = normalizar_area(usuario[5])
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
                conexao().commit()

                flash(
                    "Senha incorreta. Usuário bloqueado após 3 tentativas.",
                    "erro"
                )
            else:
                cursor.execute(
                    "UPDATE USUARIOS SET TENTATIVAS = ? WHERE ID_USUARIO = ?",
                    (tentativas, id_usuario)
                )
                conexao().commit()

                restantes = 3 - tentativas
                flash(
                    f"E-mail ou senha incorretos. Restam {restantes} tentativa(s).",
                    "erro"
                )

            return render_template("login.html", email=email)

        except Exception:
            conexao().rollback()
            app.logger.exception("Falha ao acessar o banco")
            flash("Não foi possível concluir a operação. Tente novamente.", "erro")
            return render_template("login.html", email=email)

        finally:
            cursor.close()

    return render_template("login.html", email=request.args.get("email", ""))


# LOGOUT
@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("sessao_encerrada"))


# EDITAR USUÁRIO (PROTEGIDA)
@app.route("/editar/<int:id>", methods=["GET", "POST"])
def editar_usuario(id):
    if not sessao_valida():
        return redirect(url_for("login"))

    # O usuário só pode editar a própria conta
    if id != session["id_usuario"]:
        flash("Você não pode editar outro usuário.", "erro")
        return redirect(url_for("inicio"))

    cursor = conexao().cursor()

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

            preencher = (id, nome, email, telefone)

            if not nome or len(nome) > 100:
                flash("O nome não pode estar vazio.", "erro")
                return render_template("editar_usuario.html", usuario=preencher, revisar=True), 422

            if not email_valido(email):
                flash("O e-mail não pode estar vazio.", "erro")
                return render_template("editar_usuario.html", usuario=preencher, revisar=True), 422

            if not telefone.isdigit() or len(telefone) > 20:
                flash("O telefone deve conter apenas números.", "erro")
                return render_template("editar_usuario.html", usuario=preencher, revisar=True), 422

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
                return render_template("editar_usuario.html", usuario=preencher, revisar=True), 422

            cursor.execute(
                """
                UPDATE USUARIOS
                SET NOME = ?, EMAIL = ?, TELEFONE = ?
                WHERE ID_USUARIO = ?
                """,
                (nome, email, telefone, id)
            )

            conexao().commit()

            session["usuario"] = nome
            return redirect(url_for("perfil_resultado", resultado="dados"))

        return render_template("editar_usuario.html", usuario=usuario)

    except Exception:
        conexao().rollback()
        app.logger.exception("Falha ao acessar o banco")
        flash("Não foi possível concluir a operação. Tente novamente.", "erro")
        return redirect(url_for("perfil"))

    finally:
        cursor.close()


# ALTERAR SENHA (PROTEGIDA)
@app.route("/alterar_senha", methods=["GET", "POST"])
def alterar_senha():
    if not sessao_valida():
        return redirect(url_for("login"))

    if request.method == "POST":
        senha_atual = request.form["senha_atual"]
        nova_senha = request.form["nova_senha"]
        confirmar_senha = request.form["confirmar_senha"]

        cursor = conexao().cursor()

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

            conexao().commit()

            return redirect(url_for("perfil_resultado", resultado="senha"))

        except Exception:
            conexao().rollback()
            app.logger.exception("Falha ao acessar o banco")
            flash("Não foi possível concluir a operação. Tente novamente.", "erro")
            return redirect(url_for("alterar_senha"))

        finally:
            cursor.close()

    return render_template("alterar_senha.html")



def normalizar_area(tipo):
    chave = tipo.strip().lower()
    return {"admin": "Administrador", "administrador": "Administrador",
            "professor": "Professor", "aluno": "Aluno"}.get(chave, tipo)


def destino_area():
    return {"Administrador": "gerenciar_modalidades", "Professor": "professor_aulas",
            "Aluno": "aluno_aulas"}.get(session.get("area"), "perfil")


def acesso(*areas):
    def aplicar(funcao):
        @wraps(funcao)
        def protegida(*args, **kwargs):
            if not sessao_valida():
                return redirect(url_for("login"))
            if areas and session["area"] not in areas:
                abort(403)
            return funcao(*args, **kwargs)
        return protegida
    return aplicar


def consultar(sql, parametros=()):
    cursor = conexao().cursor()
    try:
        cursor.execute(sql, parametros)
        campos = [coluna[0].lower() for coluna in cursor.description]
        return [dict(zip(campos, linha)) for linha in cursor.fetchall()]
    finally:
        cursor.close()


def executar(sql, parametros=()):
    cursor = conexao().cursor()
    try:
        cursor.execute(sql, parametros)
        if cursor.description:
            return cursor.fetchone()[0]
    finally:
        cursor.close()


def primeiro(linhas):
    if not linhas:
        abort(404)
    return linhas[0]


@app.route("/sessao-encerrada")
def sessao_encerrada():
    return render_template("sessao_encerrada.html")


@app.route("/perfil/<any(dados,senha):resultado>")
@acesso()
def perfil_resultado(resultado):
    dados = primeiro(consultar(
        "SELECT NOME, EMAIL, TELEFONE FROM USUARIOS WHERE ID_USUARIO = ?",
        (session["id_usuario"],),
    ))
    return render_template("perfil_resultado.html", resultado=resultado, dados=dados)


@app.template_filter("data_br")
def data_br(valor):
    return valor.strftime("%d/%m/%Y")


@app.template_filter("hora_br")
def hora_br(valor):
    return valor.strftime("%H:%M")


@app.template_filter("data_extenso")
def data_extenso(valor):
    meses = ("janeiro", "fevereiro", "março", "abril", "maio", "junho",
             "julho", "agosto", "setembro", "outubro", "novembro", "dezembro")
    return f"{valor.day} de {meses[valor.month - 1]} de {valor.year}"


def aulas(condicao="", parametros=()):
    linhas = consultar("""
        SELECT A.ID_AULA AS ID, A.ID_MODALIDADE, A.ID_PROFESSOR, A.DATA_AULA,
               A.HORA_INICIO, A.HORA_TERMINO, A.CAPACIDADE, A.LOCAL_AULA,
               M.NOME AS MODALIDADE, M.DESCRICAO, P.NOME AS PROFESSOR,
               (SELECT COUNT(*) FROM INSCRICOES I WHERE I.ID_AULA = A.ID_AULA) AS INSCRITOS
        FROM AULAS A JOIN MODALIDADES M ON M.ID_MODALIDADE = A.ID_MODALIDADE
        JOIN USUARIOS P ON P.ID_USUARIO = A.ID_PROFESSOR
        """ + condicao + " ORDER BY A.DATA_AULA, A.HORA_INICIO, A.ID_AULA", parametros)
    for aula in linhas:
        aula["vagas"] = aula["capacidade"] - aula["inscritos"]
    return linhas


def aula_por_id(id, professor=None):
    if professor is not None:
        return primeiro(aulas("WHERE A.ID_AULA = ? AND A.ID_PROFESSOR = ?", (id, professor)))
    return primeiro(aulas("WHERE A.ID_AULA = ?", (id,)))


def periodo_grade():
    hoje = date.today()
    try:
        dia = date.fromisoformat(request.args.get("semana", hoje.isoformat()))
        inicio = dia - timedelta(days=dia.weekday())
        if inicio < date.min + timedelta(days=7):
            raise ValueError("Período fora do intervalo disponível.")
        return inicio, inicio + timedelta(days=7)
    except (ValueError, OverflowError):
        inicio = hoje - timedelta(days=hoje.weekday())
        return inicio, inicio + timedelta(days=7)


@app.route("/grade")
@acesso("Aluno")
def aluno_aulas():
    inicio, fim = periodo_grade()
    modalidade = request.args.get("modalidade", type=int)
    vagas = request.args.get("vagas") == "sim"
    turmas = aulas("WHERE A.DATA_AULA >= ? AND A.DATA_AULA < ?", (inicio, fim))
    turmas = [aula for aula in turmas if (not modalidade or aula["id_modalidade"] == modalidade)
              and (not vagas or aula["vagas"] > 0)]
    dias = [(nome, inicio + timedelta(days=indice))
            for indice, nome in enumerate(("Seg", "Ter", "Qua", "Qui", "Sex", "Sáb", "Dom"))]
    return render_template("aluno_aulas.html", aulas=turmas, inicio=inicio, fim=fim,
                           anterior=inicio - timedelta(days=7), dias=dias,
                           modalidades=modalidades_disponiveis(), modalidade=modalidade, vagas=vagas)


def inscrito(id):
    return bool(consultar("SELECT ID_INSCRICAO FROM INSCRICOES WHERE ID_AULA = ? AND ID_ALUNO = ?",
                          (id, session["id_usuario"])))


def travar_aula(id):
    # Escritas de inscrição e capacidade disputam a mesma linha.
    return executar("UPDATE AULAS SET CAPACIDADE = CAPACIDADE WHERE ID_AULA = ? RETURNING ID_AULA", (id,))


@app.route("/grade/<int:id>", methods=["GET", "POST"])
@acesso("Aluno")
def detalhe_aluno(id):
    aula = aula_por_id(id)
    estado = "duplicada" if inscrito(id) else "lotada" if aula["vagas"] <= 0 else "disponivel"
    if request.method == "POST":
        try:
            travar_aula(id)
            aula = aula_por_id(id)
            if inscrito(id):
                estado = "duplicada"
            elif aula["vagas"] <= 0:
                estado = "lotada"
            elif aula["data_aula"] < date.today():
                estado = "passada"
            else:
                executar("INSERT INTO INSCRICOES (ID_ALUNO, ID_AULA) VALUES (?, ?)",
                         (session["id_usuario"], id))
                conexao().commit()
                flash("Sua vaga está garantida.", "sucesso")
                return redirect(url_for("detalhe_aluno", id=id))
            conexao().rollback()
        except fdb.DatabaseError:
            conexao().rollback()
            flash("A turma foi atualizada. Confira as vagas e tente novamente.", "erro")
            return redirect(url_for("detalhe_aluno", id=id))
    elif estado == "disponivel" and aula["data_aula"] < date.today():
        estado = "passada"
    return render_template("detalhe_aula.html", aula=aula, estado=estado, secao="grade")


@app.route("/minhas-aulas")
@acesso("Aluno")
def aluno_inscricoes():
    turmas = aulas("""WHERE A.DATA_AULA >= ? AND EXISTS
        (SELECT 1 FROM INSCRICOES I WHERE I.ID_AULA = A.ID_AULA AND I.ID_ALUNO = ?)""",
        (date.today(), session["id_usuario"]))
    return render_template("aluno_inscricoes.html", aulas=turmas)


@app.route("/minhas-aulas/<int:id>/cancelar", methods=["GET", "POST"])
@acesso("Aluno")
def cancelar_inscricao(id):
    aula = aula_por_id(id)
    if not inscrito(id):
        return redirect(url_for("aluno_inscricoes"))
    if request.method == "POST":
        try:
            travar_aula(id)
            executar("DELETE FROM INSCRICOES WHERE ID_AULA = ? AND ID_ALUNO = ?",
                     (id, session["id_usuario"]))
            conexao().commit()
            flash(f"Inscrição cancelada com sucesso. Sua vaga em {aula['modalidade']} foi liberada.", "sucesso")
        except fdb.DatabaseError:
            conexao().rollback()
            flash("Não foi possível cancelar a inscrição. Tente novamente.", "erro")
        return redirect(url_for("aluno_inscricoes"))
    return render_template("detalhe_aula.html", aula=aula, estado="cancelar", secao="minhas")


@app.route("/professor/aulas")
@acesso("Professor")
def professor_aulas():
    turmas = aulas("WHERE A.ID_PROFESSOR = ?", (session["id_usuario"],))
    return render_template("professor_aulas.html", aulas=turmas)


@app.route("/professor/aulas/<int:id>")
@acesso("Professor")
def detalhe_professor(id):
    aula = aula_por_id(id, session["id_usuario"])
    return render_template("detalhe_aula.html", aula=aula, estado="professor", secao="minhas")


@app.route("/professor/aulas/<int:id>/inscritos")
@acesso("Professor")
def alunos_inscritos(id):
    aula = aula_por_id(id, session["id_usuario"])
    alunos = consultar("""SELECT U.NOME, U.EMAIL FROM INSCRICOES I
        JOIN USUARIOS U ON U.ID_USUARIO = I.ID_ALUNO WHERE I.ID_AULA = ? ORDER BY U.NOME""", (id,))
    return render_template("alunos_inscritos.html", aula=aula, alunos=alunos)


def modalidades_disponiveis():
    return consultar("SELECT ID_MODALIDADE AS ID, NOME FROM MODALIDADES WHERE ATIVA = 'S' ORDER BY NOME")


def professores_disponiveis():
    return consultar("""SELECT ID_USUARIO AS ID, NOME FROM USUARIOS
        WHERE UPPER(TIPO_USUARIO) = 'PROFESSOR' AND ATIVO = 1 ORDER BY NOME""")


def lista_modalidades(id=None):
    sql = """SELECT M.ID_MODALIDADE AS ID, M.NOME, M.DESCRICAO,
        (SELECT COUNT(*) FROM AULAS A WHERE A.ID_MODALIDADE = M.ID_MODALIDADE) AS VINCULOS
        FROM MODALIDADES M"""
    return consultar(sql + " ORDER BY M.ID_MODALIDADE") if id is None else consultar(
        sql + " WHERE M.ID_MODALIDADE = ?", (id,))


def lista_professores(id=None):
    sql = """SELECT ID_USUARIO AS ID, NOME, EMAIL, TELEFONE FROM USUARIOS
        WHERE UPPER(TIPO_USUARIO) = 'PROFESSOR'"""
    pessoas = consultar(sql + " ORDER BY NOME") if id is None else consultar(
        sql + " AND ID_USUARIO = ?", (id,))
    for pessoa in pessoas:
        especialidades = consultar("""SELECT M.ID_MODALIDADE AS ID, M.NOME
            FROM PROFESSOR_MODALIDADES PM JOIN MODALIDADES M ON M.ID_MODALIDADE = PM.ID_MODALIDADE
            WHERE PM.ID_PROFESSOR = ? ORDER BY M.NOME""", (pessoa["id"],))
        pessoa["especialidades"] = " · ".join(item["nome"] for item in especialidades)
        pessoa["modalidades"] = [item["id"] for item in especialidades]
    return pessoas


ADMIN = {
    "modalidades": ("Modalidades", "modalidade", "gerenciar_modalidades", "às modalidades"),
    "aulas": ("Aulas", "aula", "gerenciar_aulas", "às aulas"),
    "professores": ("Professores", "professor", "gerenciar_professores", "aos professores"),
}


@app.route("/administrador")
@acesso("Administrador")
def administrador():
    return redirect(url_for("gerenciar_modalidades"))


@app.route("/administrador/modalidades")
@acesso("Administrador")
def gerenciar_modalidades():
    return render_template("gerenciar_modalidades.html", itens=lista_modalidades())


@app.route("/administrador/aulas")
@acesso("Administrador")
def gerenciar_aulas():
    inicio, fim = periodo_grade()
    turmas = aulas("WHERE A.DATA_AULA >= ? AND A.DATA_AULA < ?", (inicio, fim))
    return render_template("gerenciar_aulas.html", aulas=turmas, inicio=inicio, fim=fim)


@app.route("/administrador/professores")
@acesso("Administrador")
def gerenciar_professores():
    return render_template("gerenciar_professores.html", itens=lista_professores())


def registro_admin(tipo, id):
    if tipo == "aulas":
        return aula_por_id(id)
    return primeiro(lista_modalidades(id) if tipo == "modalidades" else lista_professores(id))


class DadosInvalidos(ValueError):
    def __init__(self, campo, mensagem, titulo=None):
        super().__init__(mensagem)
        self.campo = campo
        self.titulo = titulo


def salvar_modalidade(id, dados):
    nome, descricao = dados["nome"], dados["descricao"]
    if not nome or len(nome) > 60 or not descricao or len(descricao) > 250:
        raise DadosInvalidos("nome" if not nome or len(nome) > 60 else "descricao",
                             "Informe um nome de até 60 caracteres e uma descrição de até 250.")
    if consultar("SELECT ID_MODALIDADE FROM MODALIDADES WHERE LOWER(NOME) = LOWER(?) AND ID_MODALIDADE <> ?",
                 (nome, id or 0)):
        raise DadosInvalidos("nome", "Este nome já está em uso. Informe um nome diferente.", "Modalidade já cadastrada.")
    if id is None:
        return executar("INSERT INTO MODALIDADES (NOME, DESCRICAO, ATIVA) VALUES (?, ?, 'S') RETURNING ID_MODALIDADE",
                        (nome, descricao))
    executar("UPDATE MODALIDADES SET NOME = ?, DESCRICAO = ? WHERE ID_MODALIDADE = ?", (nome, descricao, id))
    return id


def salvar_aula(id, dados):
    try:
        modalidade, professor = int(dados["id_modalidade"]), int(dados["id_professor"])
        dia, inicio, fim = date.fromisoformat(dados["data_aula"]), time.fromisoformat(dados["hora_inicio"]), time.fromisoformat(dados["hora_termino"])
        capacidade = int(dados["capacidade"])
    except ValueError:
        raise DadosInvalidos("", "Preencha os campos da aula com valores válidos.") from None
    if fim <= inicio:
        raise DadosInvalidos("hora_termino", "O término deve ser posterior ao início.", "Horário final inválido.")
    if modalidade not in {item["id"] for item in modalidades_disponiveis()}:
        raise DadosInvalidos("id_modalidade", "Selecione uma modalidade ativa.")
    if professor not in {item["id"] for item in professores_disponiveis()}:
        raise DadosInvalidos("id_professor", "Selecione um professor ativo.")
    if id is not None:
        travar_aula(id)
        minimo = max(1, aula_por_id(id)["inscritos"])
    else:
        minimo = 1
    if capacidade < minimo:
        raise DadosInvalidos("capacidade", f"Informe uma capacidade de pelo menos {minimo}.")
    if len(dados["local_aula"]) > 100:
        raise DadosInvalidos("local_aula", "Informe um local de até 100 caracteres.")
    valores = (modalidade, professor, dia, inicio, fim, capacidade, dados["local_aula"] or None)
    if id is None:
        return executar("""INSERT INTO AULAS (ID_MODALIDADE, ID_PROFESSOR, DATA_AULA, HORA_INICIO,
            HORA_TERMINO, CAPACIDADE, LOCAL_AULA) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING ID_AULA""", valores)
    executar("""UPDATE AULAS SET ID_MODALIDADE = ?, ID_PROFESSOR = ?, DATA_AULA = ?, HORA_INICIO = ?,
        HORA_TERMINO = ?, CAPACIDADE = ?, LOCAL_AULA = ? WHERE ID_AULA = ?""", valores + (id,))
    return id


def salvar_professor(id, dados):
    nome, email, telefone = dados["nome"], dados["email"].lower(), dados["telefone"]
    for campo, valido in (("nome", bool(nome) and len(nome) <= 100), ("email", email_valido(email)),
                          ("telefone", telefone.isdigit() and len(telefone) <= 20)):
        if not valido:
            raise DadosInvalidos(campo, "Preencha este campo com um valor válido.")
    if consultar("SELECT ID_USUARIO FROM USUARIOS WHERE LOWER(EMAIL) = ? AND ID_USUARIO <> ?", (email, id or 0)):
        raise DadosInvalidos("email", "Este e-mail já está cadastrado.")
    modalidades = dados["modalidades"]
    if not modalidades or not set(modalidades) <= {item["id"] for item in modalidades_disponiveis()}:
        raise DadosInvalidos("modalidades", "Selecione uma ou mais modalidades ativas.")
    if id is None:
        senha = dados["senha"]
        if not senha_forte(senha):
            raise DadosInvalidos("senha", "Use pelo menos 8 caracteres, com maiúscula, minúscula, número e símbolo.")
        id = executar("""INSERT INTO USUARIOS (NOME, EMAIL, TELEFONE, SENHA, TIPO_USUARIO)
            VALUES (?, ?, ?, ?, 'Professor') RETURNING ID_USUARIO""",
            (nome, email, telefone, generate_password_hash(senha).decode("utf-8")))
    else:
        executar("UPDATE USUARIOS SET NOME = ?, EMAIL = ?, TELEFONE = ? WHERE ID_USUARIO = ?",
                 (nome, email, telefone, id))
        executar("DELETE FROM PROFESSOR_MODALIDADES WHERE ID_PROFESSOR = ?", (id,))
    for modalidade in modalidades:
        executar("INSERT INTO PROFESSOR_MODALIDADES (ID_PROFESSOR, ID_MODALIDADE) VALUES (?, ?)",
                 (id, modalidade))
    return id


CAMPOS = {
    "modalidades": ("nome", "descricao"),
    "aulas": ("id_modalidade", "id_professor", "data_aula", "hora_inicio", "hora_termino", "capacidade", "local_aula"),
    "professores": ("nome", "email", "telefone", "senha"),
}


@app.route("/administrador/<any(modalidades,aulas,professores):tipo>/cadastrar", methods=["GET", "POST"])
@app.route("/administrador/<any(modalidades,aulas,professores):tipo>/<int:id>/editar", methods=["GET", "POST"])
@acesso("Administrador")
def formulario_admin(tipo, id=None):
    original = registro_admin(tipo, id) if id is not None else {}
    dados = original
    erro = None
    if request.method == "POST":
        dados = {campo: request.form.get(campo, "").strip() for campo in CAMPOS[tipo]}
        dados["modalidades"] = list(dict.fromkeys(request.form.getlist("modalidades", type=int)))
        salvar = {"modalidades": salvar_modalidade, "aulas": salvar_aula, "professores": salvar_professor}[tipo]
        try:
            salvo = salvar(id, dados)
            conexao().commit()
            return redirect(url_for("resultado_admin", tipo=tipo, id=salvo))
        except DadosInvalidos as invalido:
            conexao().rollback()
            erro = invalido
        except fdb.DatabaseError:
            conexao().rollback()
            app.logger.exception("Falha ao salvar %s", tipo)
            erro = DadosInvalidos("", "Não foi possível salvar. Confira se já existe um registro com esses dados.")
        dados.pop("senha", None)
    return render_template("formulario_admin.html", tipo=tipo, meta=ADMIN[tipo], dados=dados,
                           original=original, editando=id is not None, erro=erro,
                           modalidades=modalidades_disponiveis() if tipo != "modalidades" else [],
                           professores=professores_disponiveis() if tipo == "aulas" else []), 422 if erro else 200


@app.route("/administrador/<any(modalidades,aulas,professores):tipo>/<int:id>/salvo")
@acesso("Administrador")
def resultado_admin(tipo, id):
    return render_template("resultado_admin.html", tipo=tipo, meta=ADMIN[tipo], dados=registro_admin(tipo, id))


@app.route("/administrador/<any(modalidades,aulas):tipo>/<int:id>/excluir", methods=["GET", "POST"])
@acesso("Administrador")
def excluir_admin(tipo, id):
    dados = registro_admin(tipo, id)
    if request.method == "POST":
        try:
            if tipo == "modalidades":
                if dados["vinculos"]:
                    raise DadosInvalidos("", "Reclassifique as aulas vinculadas antes de excluir esta modalidade.")
                executar("DELETE FROM PROFESSOR_MODALIDADES WHERE ID_MODALIDADE = ?", (id,))
                executar("DELETE FROM MODALIDADES WHERE ID_MODALIDADE = ?", (id,))
                mensagem = f"Modalidade excluída com sucesso. {dados['nome']} foi removida."
            else:
                travar_aula(id)
                executar("DELETE FROM INSCRICOES WHERE ID_AULA = ?", (id,))
                executar("DELETE FROM AULAS WHERE ID_AULA = ?", (id,))
                mensagem = f"Aula excluída com sucesso. {dados['modalidade']} foi removida da grade."
            conexao().commit()
            flash(mensagem, "sucesso")
            filtros = {"semana": dados["data_aula"]} if tipo == "aulas" else {}
            return redirect(url_for(ADMIN[tipo][2], **filtros))
        except DadosInvalidos as erro:
            conexao().rollback()
            flash(str(erro), "erro")
        except fdb.DatabaseError:
            conexao().rollback()
            flash("Não foi possível excluir. Confira os vínculos e tente novamente.", "erro")
    return render_template("excluir_admin.html", tipo=tipo, meta=ADMIN[tipo], dados=dados)


@app.cli.command("criar-admin")
@click.option("--nome", prompt="Nome")
@click.option("--email", prompt="E-mail")
@click.password_option(prompt="Senha")
def criar_admin(nome, email, password):
    """Cadastre uma conta administrativa no banco configurado."""
    nome, email = nome.strip(), email.strip().lower()
    if not nome or len(nome) > 100 or not email_valido(email):
        raise click.ClickException("Informe um nome e um e-mail válidos.")
    if not senha_forte(password):
        raise click.ClickException("Use uma senha forte com maiúscula, minúscula, número e símbolo.")
    if consultar("SELECT ID_USUARIO FROM USUARIOS WHERE LOWER(EMAIL) = ?", (email,)):
        raise click.ClickException("Já existe uma conta com esse e-mail.")
    executar("""INSERT INTO USUARIOS (NOME, EMAIL, SENHA, TIPO_USUARIO)
        VALUES (?, ?, ?, 'Administrador')""",
        (nome, email, generate_password_hash(password).decode("utf-8")))
    conexao().commit()
    click.echo("Conta de administrador criada.")


if __name__ == "__main__":
    app.run()
