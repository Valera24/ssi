import os
import sys
import time
from typing import Optional

# Импорт наших модулей
from infrastructure.ledger import LedgerService
from agents.issuer import IssuerAgent
from agents.holder import HolderAgent
from agents.verifier import VerifierAgent

# Для красоты вывода (цвета в консоли)
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    YELLOW = '\033[93m'

def print_step(msg):
    print(f"\n{Colors.HEADER}{'='*60}\n{msg}\n{'='*60}{Colors.ENDC}")

def print_info(agent, msg):
    print(f"{Colors.BLUE}[{agent}]{Colors.ENDC} {msg}")

def print_success(msg):
    print(f"{Colors.GREEN}[SUCCESS] {msg}{Colors.ENDC}")

def print_error(msg):
    print(f"{Colors.FAIL}[ERROR] {msg}{Colors.ENDC}")

# --- Глобальное состояние (Симуляция мира) ---
ledger = LedgerService()
# Удаляем старый файл реестра для чистого старта
if os.path.exists("data/ledger_storage.json"):
    os.remove("data/ledger_storage.json")
    ledger = LedgerService() # Реинициализация

# Создаем Агентов
issuer_bsu = IssuerAgent(ledger, name="BSU (University)")
issuer_gov = IssuerAgent(ledger, name="MVD (Government)")
holder = HolderAgent(ledger, name="Ivan Student")
verifier = VerifierAgent(ledger, domain="bank.example.com", name="Bank Verifier")

# Глобальные переменные для хранения состояния между шагами меню
schema_id_diploma: Optional[str] = None
schema_passport_id = None
def scenario_setup():

    
    """Сценарий 1: Регистрация участников и настройка доверия (Trust Setup)"""
    print_step("SCENARIO 1: SYSTEM SETUP & REGISTRATION")
    
    # 1. Эмитент регистрируется в реестре
    print_info("Issuer", "Registering DID in Public Ledger...")
    issuer_bsu_did = issuer_bsu.setup()
    print_success(f"Issuer DID anchored: {issuer_bsu_did}")
    issuer_gov_did = issuer_gov.setup()
    print_success(f"Issuer DID anchored: {issuer_gov_did}")

    # 2. Эмитент публикует схему Диплома
    global schema_diploma_id, schema_passport_id
    print_info("Issuer", "Publishing 'University Degree' Schema...")
    schema_diploma_id = issuer_bsu.publish_schema(
        schema_name="University Degree Credential",
        attributes=["degree", "faculty"]
    )
    print_info("Issuer", "Publishing 'Passport' Schema...")
    schema_passport_id = issuer_bsu.publish_schema(
        schema_name="Passport Credential",
        attributes=["citizenship", "age"]
    )
    # 3. Владелец создает кошелек (Setup Wallet)
    print_info("Holder", "Initializing Wallet and Global Identity...")
    holder_did = holder.setup_main_identity()
    print_success(f"Holder Global DID created: {holder_did}")

    # 4. Верификатор настраивает список доверия (Governance)
    print_info("Verifier", "Updating Trusted Issuer List (Governance)...")
    verifier.add_trusted_issuer(issuer_bsu_did)
    verifier.add_trusted_issuer(issuer_gov_did)
    print_success(f"Verifier now trusts: {issuer_bsu_did}, {issuer_gov_did}")
def scenario_manage_did():
    """2. Управление Персонами (DID)"""
    print_step("2. MANAGE HOLDER PERSONAS")
    
    while True:
        dids = holder.list_personas()
        print(f"\nCurrent Personas ({len(dids)}):")
        for did, alias in dids.items():
            print(f" - {alias}: {did}")
            
        print(f"\n{Colors.YELLOW}Actions:{Colors.ENDC}")
        print(" [n] Create New Persona")
        print(" [b] Back to Main Menu")
        
        choice = input("Select: ")
        if choice == 'n':
            alias = input("Enter alias (e.g., 'Work', 'Private'): ")
            holder.create_persona(alias)
            print_success(f"Persona '{alias}' created.")
        elif choice == 'b':
            break

def scenario_issuance():
    """3. Получение VC"""
    print_step("3. REQUEST CREDENTIAL")
    
    # Выбор Эмитента
    print("Select Issuer:")
    print(" 1. BSU (University) -> Get Diploma")
    print(" 2. MVD (Government) -> Get Passport")
    global issuer_bsu, issuer_gov
    i_choice = input("Choice: ")
    if i_choice == '1':
        active_issuer = issuer_bsu
        schema = schema_diploma_id
        claims = {"degree": "Bachelor", "faculty": "FPMI"}
        doc_name = "Diploma"
    elif i_choice == '2':
        active_issuer = issuer_gov
        schema = schema_passport_id
        claims = {"citizenship": "RB", "age": "21"}
        doc_name = "Passport"
    else:
        return

    # Выбор DID (на кого выдать)
    print("\nSelect your Persona for this document:")
    dids = list(holder.list_personas().items())
    if not dids:
        print("No DIDs found! Create one in Manage DID menu first.")
        return

    for idx, (did, alias) in enumerate(dids):
        print(f" {idx+1}. {alias} ({did[:20]}...)")
    
    d_choice = int(input("Choice: ")) - 1
    target_did = dids[d_choice][0] # Сам DID строка
    
    
    # Эмиссия
    vc = active_issuer.issue_credential(target_did, claims, schema_id=schema)
    holder.receive_credential(vc)
    print_success(f"Received {doc_name}.")


def scenario_verification():
    """Сценарий 3: Аутентификация (Verification & Pairwise DID)"""
    print_step("SCENARIO 4: DECENTRALIZED AUTHENTICATION")
    if not holder.credentials:
        print_error("Wallet is empty! Run Scenario 2 first.")
        return
    print("What policy service should enforce?")
    print(" 1. Require Diploma (Login as Specialist)")
    print(" 2. Require Passport (Login as Citizen)")
    choice = input("Choice: ")
    if choice == '1':
        req_schema = schema_diploma_id
        reason = "Job Portal Access"
    else:
        req_schema = schema_passport_id
        reason = "Gov Services Access"
   
    print("Verifier Service requires access.")
   

    
    # 1. Верификатор создает запрос (Challenge)
    print_info("Verifier", "User requested access. Generating Challenge...")
    
    req = verifier.create_request(req_schema , reason=reason)
    
    # 2. Holder обрабатывает запрос
    print_info("Holder", "Processing request...")
    
    
    # Б. Генерация VP (Подписание)

    vp = holder.create_presentation(req)
    
    if not vp:
        print_error("Failed to create presentation.")
        return

    # 3. Верификатор проверяет
    print_info("Verifier", "Verifying Presentation via Ledger...")
    is_valid = verifier.verify_presentation(vp)
    
    if is_valid:
        print_success("ACCESS GRANTED!")
    else:
        print_error("ACCESS DENIED.")

def main():
    while True:
        print(f"\n{Colors.BOLD}=== SSI PROTOTYPE CLI ==={Colors.ENDC}")
        print("1. Setup System (Registration)")
        print("2. Create Persona(DID in Holder)")
        print("3. Issue Credential (BSU -> Holder)")
        print("4. Verify Access (Holder -> Bank)")
        print("5. Show Wallet Contents")
        print("6. Exit")
        
        choice = input("\nSelect action: ")
        
        if choice == "1":
            scenario_setup()
        elif choice == "2":
            scenario_manage_did()
        elif choice == "3":
            scenario_issuance()
        elif choice == "4":
            scenario_verification()
        elif choice == "5":
            print(f"\nCredentials in wallet: {len(holder.credentials)}")
            for i, vc in enumerate(holder.credentials):
                print(f"{i+1}. Issuer: {vc.issuer[:15]}...")
        elif choice == "6":
            print("Bye!")
            break
        else:
            print("Invalid option")

if __name__ == "__main__":
    main()