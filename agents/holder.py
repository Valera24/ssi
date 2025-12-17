from typing import Dict, List, Optional, Any

from agents.base import IdentityAgent
from core.crypto import CryptoService, create_proof
from core.models import VerifiableCredential, VerifiablePresentation, PresentationRequest
from infrastructure.ledger import LedgerService

class HolderAgent(IdentityAgent):
    """
    Агент Владельца (Identity Wallet).
    Реализует функции:
    1. DKMS: Управление множеством цифровых личностей (DID).
    2. Хранение VC: Безопасное локальное хранилище.
    3. Генерация VP: Создание доказательств владения.
    """

    def __init__(self, ledger: LedgerService, name: str = "Holder"):
        super().__init__(ledger, name)
        
        # --- DKMS (Decentralized Key Management) ---
        # Хранилище приватных ключей: { "did": "private_key_hex" }
        # В реальном приложении это зашифрованная БД или доступ к Secure Element
        self.keystore: Dict[str, str] = {}
        
        # Алиасы для удобства пользователя: {did: "Work Profile"}
        self.did_aliases: Dict[str, str] = {}

        # Хранилище сертификатов (Wallet Storage)
        self.credentials: List[VerifiableCredential] = []

    def setup_main_identity(self) -> str:
        """Создает основную (публичную) личность."""
        did = self.create_and_register_did()
        # Сохраняем ключ в keystore
        self.keystore[did] = self._private_key
        return did

    def create_persona(self, alias: str) -> str:
        """Явное создание новой цифровой личности (DID)."""
        print(f"[{self.name}] Creating new Persona: '{alias}'...")
        # Используем базовый метод для генерации и регистрации
        did = self.create_and_register_did()
        
        # Сохраняем ключи и алиас
        self.keystore[did] = self._private_key
        self.did_aliases[did] = alias
        return did

    def list_personas(self) -> Dict[str, str]:
        """Возвращает список доступных DID."""
        return self.did_aliases

    def receive_credential(self, vc: VerifiableCredential):
        """
        Получение и сохранение VC.
        Включает проверку подписи Эмитента перед сохранением.
        """
        print(f"[{self.name}] Receiving credential from {vc.issuer[:15]}...")

        # 1. Резолвинг DID Эмитента
        issuer_doc = self.ledger.resolve_did(vc.issuer)
        if not issuer_doc:
            print(f"[{self.name}] ERROR: Unknown Issuer {vc.issuer}")
            return

        # 2. Проверка подписи (Integrity Check)
        # Нам нужен ключ assertion/verification
        issuer_key = issuer_doc.retrieve_verification_key()
        
        # Подготавливаем данные (убираем proof)
        vc_payload = vc.to_dict()
        proof = vc_payload.pop('proof', None)
        
        if not proof or not CryptoService.verify_signature(vc_payload, proof['jws'], issuer_key):
            print(f"[{self.name}] ERROR: Invalid Issuer Signature! Discarding VC.")
            return

        # 3. Сохранение
        self.credentials.append(vc)
        print(f"[{self.name}] VC stored. Subject: {self.did_aliases.get(vc.subject_did, 'Unknown')}")

    def create_presentation(self, request: PresentationRequest) -> Optional[VerifiablePresentation]:
        """
        Алгоритм 2.4.3 (Шаг 2).
        Формирование VP в ответ на запрос Верификатора.
        """
        print(f"[{self.name}] Processing Presentation Request from {request.domain}...")
        print(f"[{self.name}] Searching for credentials matching: {request.input_descriptors[0]['id']}...")
        # 1. Поиск подходящего VC (Filter)
        # Упрощенная логика: ищем первый VC, который подходит под требования
        # В реальности здесь сложная логика Presentation Exchange
        target_vc = None
        
        # Извлекаем требование по типу (из input_descriptors)
        # Для прототипа берем первый дескриптор
        if request.input_descriptors:
            required_type = request.input_descriptors[0]['constraints']['fields'][0]['filter']['pattern']
            
            for vc in self.credentials:
                
                 if vc.credential_schema and vc.credential_schema['id'] == required_type and vc.is_valid_now():
                    target_vc = vc
                    break
        
        if not target_vc:
            print(f"[{self.name}] No matching valid credential found for request.")
            return None
        
        
        # 2. Определение субъекта (Кто владелец этого VC?)
        # VC выдан на определенный DID. Мы должны найти от него ключ.
        subject_did = target_vc.subject_did
        alias = self.did_aliases.get(subject_did, "Unknown")
        print(f"[{self.name}] Found VC! Using Persona: '{alias}' ({subject_did[:15]}...)")
        private_key = self.keystore.get(subject_did)

        if not private_key:
            print(f"[{self.name}] ERROR: I hold the VC, but lost the private key for {subject_did}!")
            return None

        # 3. Подписание (Proof of Possession)
        # Подписываем: (VC + Nonce)
        # Сначала создаем объект VP без подписи
        vp = VerifiablePresentation(
            verifiable_credential=[target_vc], # Список!
            nonce=request.nonce,
            holder=subject_did
        )
        
        # Генерируем подпись
        # verification_method должен указывать на ключ владельца в реестре
        key_id = f"{subject_did}#key-1"
        proof = create_proof(
            data=vp.to_dict(),
            private_key_hex=private_key,
            verification_method=key_id
        )
        vp.proof = proof

        print(f"[{self.name}] Presentation generated for {request.domain}")
        return vp