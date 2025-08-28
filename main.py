#Nome: Mariana dos Santos Nicola 
#RM: 561698
#Turma: 1TDCPG
# Fazendo as importações 
from mysql import connector
from pymongo import MongoClient

# Conectando ao Banco do MySQL e tratando erros
try:
    conexao = connector.connect(
        host="127.0.0.1",
        port=3306,
        user='root',
        password='fiap',
        database='vuln_mgmt',
    )
    print("Conexão estabelecida com o banco!")
except Exception as e:
    print("Erro ao conectar ao MySQL", e)
    exit(1)

cursor = conexao.cursor(dictionary=True)

# Conectado na tabela do MySQL
try:
    cursor.execute("SHOW TABLES LIKE 'softwares'")
    resultado = cursor.fetchall()

    if not resultado:
        print("A tabela 'softwares' não existe. Criando-a...")
        criar_tabela_softwares = """
        CREATE TABLE softwares(
            `id` int primary key auto_increment,
            `code` varchar(10) not null unique,
            `name` varchar(100) not null,
            `description` varchar(250),
            `vulnerable` boolean default false
        );
        """
        cursor.execute(criar_tabela_softwares)
        print("Tabela 'softwares' criada com sucesso")
    else:
        print("A tabela 'softwares' já existe")

except Exception as e:
    print("Erro ao verificar/criar tabela", e)
    cursor.close()
    conexao.close()
    exit(1)

# Conectando ao Banco do MongoDB e tratando erros
try:
    cliente_mongo = MongoClient("mongodb://localhost:27017")
    db_mongo = cliente_mongo["vuln_database"]
    vulnerabilities_connection = db_mongo["vulnerabilities"]
    print("Conexão Estabelecida com o MongoDB!")

except Exception as e:
    print("Erro ao conectar com o MongoDB", e)
    exit(1)


# Funções CRUD 

def cadastrar_software():
    name = input("Insira o nome: ").strip()
    code = input("Insira o código do software: ").strip()
    description = input("Insira a descrição do software: ").strip()

    try:
        cursor.execute(
            "INSERT INTO softwares (name, code, description) VALUES (%s,%s,%s)",
            (name, code, description)
        )
        conexao.commit()
        print("Software Cadastrado com Sucesso!")
    except Exception as e:
        print("Erro ao cadastrar o software", e)


def listar_softwares():
    try:
        cursor.execute("SELECT * FROM softwares")
        itens = cursor.fetchall()

        if not itens:
            print("Nenhum software cadastrado.")
        else:
            for item in itens:
                print(f"Código: {item['code']} | Nome: {item['name']} | Descrição: {item['description']}")
    except Exception as e:
        print("Erro ao listar softwares:", e)


def procurar_software_código():
    codigo = input("Digite o código do software: ").strip()
    try:
        cursor.execute("SELECT * FROM softwares WHERE code = %s", (codigo,))
        software = cursor.fetchone()

        if not software:
            print("Software não encontrado")
            return
        
        print(f"\n--- Detalhes do Software ---")
        print(f"Nome: {software['name']}")
        print(f"Código: {software['code']}")
        print(f"Descrição: {software['description']}")
        print(f"Vulnerável: {software['vulnerable']}")

        vulns = vulnerabilities_connection.find({"code": codigo})
        print("\n--- Vulnerabilidades ---")
        for v in vulns:
            print(f"Title: {v['title']} | CVE: {v['cve']} | Severity: {v['severity']} | Fixed: {v.get('fixed', False)}")

    except Exception as e:
        print("Erro ao procurar software:", e)


def alterar_software():
    codigo = input("Digite o código do software que deseja alterar: ").strip()
    try:
        cursor.execute("SELECT * FROM softwares WHERE code = %s", (codigo,))
        software = cursor.fetchone()

        if not software:
            print("Software não encontrado")
            return

        print(f"Software atual: Nome={software['name']} | Descrição={software['description']}")
        novo_nome = input("Novo nome (pressione ENTER para manter): ").strip()
        nova_desc = input("Nova descrição (ENTER para limpar): ").strip()

        if not novo_nome:
            novo_nome = software['name']
        if not nova_desc:
            nova_desc = None

        cursor.execute(
            "UPDATE softwares SET name=%s, description=%s WHERE code=%s",
            (novo_nome, nova_desc, codigo)
        )
        conexao.commit()
        print("Software atualizado com sucesso!")
    except Exception as e:
        print("Erro ao alterar software:", e)


def excluir_software():
    codigo = input("Digite o código do software que deseja excluir: ").strip()
    try:
        cursor.execute("SELECT * FROM softwares WHERE code = %s", (codigo,))
        software = cursor.fetchone()

        if not software:
            print("Software não encontrado.")
            return

        confirmar = input(f"Tem certeza que deseja excluir '{software['name']}'? (s/n): ").strip().lower()
        if confirmar != "s":
            print("Exclusão cancelada.")
            return

        cursor.execute("DELETE FROM softwares WHERE code = %s", (codigo,))
        conexao.commit()

        vulnerabilities_connection.delete_many({"code": codigo})
        print("Software excluído com sucesso!")
    except Exception as e:
        print("Erro ao excluir software:", e)


def cadastrar_vulnerabilidade():
    codigo = input("Digite o código do software a ser cadastrado: ").strip()
    try:
        cursor.execute("SELECT * FROM softwares WHERE code = %s", (codigo,))
        software = cursor.fetchone()

        if not software:
            print("Software não encontrado.")
            return

        title = input("Título da vulnerabilidade: ").strip()
        cve = input("CVE: ").strip()
        severity = input("Severidade (low, medium, high, critical): ").strip().lower()

        vuln = {"code": codigo, "title": title, "cve": cve, "severity": severity, "fixed": False}
        vulnerabilities_connection.insert_one(vuln)

        cursor.execute("UPDATE softwares SET vulnerable = TRUE WHERE code = %s", (codigo,))
        conexao.commit()
        print("Vulnerabilidade cadastrada com sucesso!")
    except Exception as e:
        print("Erro ao cadastrar vulnerabilidade:", e)


def resolver_vulnerabilidade():
    codigo = input("Digite o código do software: ").strip()
    try:
        vulns = list(vulnerabilities_connection.find({"code": codigo, "fixed": False}))

        if not vulns:
            print("Nenhuma vulnerabilidade aberta para este software.")
            return

        print("\nVulnerabilidades abertas:")
        for v in vulns:
            print(f"CVE: {v['cve']} | Título: {v['title']} | Severidade: {v['severity']}")

        cve_corrigir = input("Digite o CVE da vulnerabilidade a corrigir: ").strip()

        result = vulnerabilities_connection.update_one(
            {"code": codigo, "cve": cve_corrigir},
            {"$set": {"fixed": True}}
        )

        if result.modified_count > 0:
            print("Vulnerabilidade marcada como corrigida.")
        else:
            print("Nenhuma vulnerabilidade encontrada com esse CVE.")

        abertas = vulnerabilities_connection.count_documents({"code": codigo, "fixed": False})
        if abertas == 0:
            cursor.execute("UPDATE softwares SET vulnerable = FALSE WHERE code = %s", (codigo,))
            conexao.commit()
    except Exception as e:
        print("Erro ao resolver vulnerabilidade:", e)


def listar_softwares_vulneraveis():
    try:
        cursor.execute("SELECT * FROM softwares WHERE vulnerable = TRUE")
        itens = cursor.fetchall()

        if not itens:
            print("Nenhum software vulnerável encontrado.")
        else:
            print("\n--- Softwares Vulneráveis ---")
            for item in itens:
                print(f"Código: {item['code']} | Nome: {item['name']}")
    except Exception as e:
        print("Erro ao listar softwares vulneráveis:", e)


# Menu 
def menu():
    while True:
        print("\n===== MENU =====")
        print("1. Cadastrar Software")
        print("2. Listar Softwares")
        print("3. Procurar Software Pelo Código")
        print("4. Alterar Software")
        print("5. Excluir Software")
        print("6. Cadastrar Vulnerabilidade")
        print("7. Resolver Vulnerabilidade")
        print("8. Listar Softwares Vulneráveis")
        print("9. Sair")

        opcao = input("Digite o número da opção desejada: ").strip()

        if opcao == "1":
            cadastrar_software()
        elif opcao == "2":
            listar_softwares()
        elif opcao == "3":
            procurar_software_código()
        elif opcao == "4":
            alterar_software()
        elif opcao == "5":
            excluir_software()
        elif opcao == "6":
            cadastrar_vulnerabilidade()
        elif opcao == "7":
            resolver_vulnerabilidade()
        elif opcao == "8":
            listar_softwares_vulneraveis()
        elif opcao == "9":
            print("Saindo do programa...")
            break
        else:
            print("Opção Inválida")


# Execução do script
if __name__ == "__main__":
    menu()

cursor.close()
conexao.close()
