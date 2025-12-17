from typing import Optional, Tuple
from core.crypto import CryptoService
from core.models import DIDDocument
from infrastructure.ledger import LedgerService

class IdentityAgent:
    """
    Базовый класс для всех участников SSI (Issuer, Holder, Verifier).
    Реализует фундаментальные функции:
    1. Генерация ключей.
    2. Создание и регистрация DID.
    3. Подписание данных.
    """

    def __init__(self, ledger: LedgerService, name: str = "Agent"):
        self.ledger = ledger
        self.name = name
        
        # Основная идентичность агента
        self.did: Optional[str] = None
        self._private_key: Optional[str] = None
        self.public_key: Optional[str] = None

    def create_and_register_did(self) -> str:
        """
        Генерация новой идентичности и регистрация её в реестре.
        Алгоритм 2.4.1.
        
        Returns:
            str: Созданный DID.
        """
        print(f"[{self.name}] Generating new identity...")
        
        # 1. Генерация ключей
        priv, pub = CryptoService.generate_keypair()
        
        # 2. Формирование DID
        did = CryptoService.derive_did(pub, method="mock")
        
        # 3. Создание DID Document
        # Используем фабричный метод из models.py
        did_doc = DIDDocument.create(did, pub)
        
        # 4. Подпись транзакции (Self-Certification)
        # Подписываем словарь документа
        signature = CryptoService.sign_data(did_doc.to_dict(), priv)
        
        # 5. Отправка в Реестр
        self.ledger.register_did(did_doc, signature)
        
        # Сохраняем состояние в памяти агента
        self.did = did
        self._private_key = priv
        self.public_key = pub
        
        print(f"[{self.name}] Identity established: {self.did}")
        return did

    def sign_payload(self, data: dict) -> str:
        """Вспомогательный метод для подписания любых данных текущим ключом."""
        if not self._private_key:
            raise RuntimeError(f"Agent {self.name} has no private key yet!")
        return CryptoService.sign_data(data, self._private_key)