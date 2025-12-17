import json
import os
from typing import Optional, Dict, Any
from dataclasses import asdict

from core.models import DIDDocument, Serializable
from core.crypto import CryptoService

# Путь к файлу-имитатору базы данных блокчейна
LEDGER_FILE = "data/ledger_storage.json"

class LedgerError(Exception):
    """Базовый класс ошибок реестра."""
    pass

class LedgerService:
    """
    Эмуляция распределенного реестра (Permissioned Ledger).
    Реализует интерфейсы для регистрации DID, схем и проверки статусов.
    """

    def __init__(self):
        self.storage_file = LEDGER_FILE
        self._ensure_storage_exists()
        # В памяти держим кэш состояния (State Trie emulation)
        self.state: Dict[str, Any] = self._load_state()

    def _ensure_storage_exists(self):
        """Создает файл хранилища, если он не существует."""
        os.makedirs(os.path.dirname(self.storage_file), exist_ok=True)
        if not os.path.exists(self.storage_file):
            initial_state = {
                "dids": {},      # DID Registry
                "schemas": {},   # Schema Registry
            }
            self._save_state_to_disk(initial_state)

    def _load_state(self) -> Dict[str, Any]:
        """Загрузка состояния из файла (Block Sync)."""
        with open(self.storage_file, 'r', encoding='utf-8') as f:
            return json.load(f)

    def _save_state_to_disk(self, state: Dict[str, Any]):
        """Фиксация транзакции (Commit Block)."""
        with open(self.storage_file, 'w', encoding='utf-8') as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
        # Обновляем кэш в памяти
        self.state = state

    # --- 1. DID Registry Functions ---

    def register_did(self, did_doc: DIDDocument, signature_hex: str) -> bool:
        """
        Публикация DID Document.
        Имитирует транзакцию: 'Register DID'.
        
        Args:
            did_doc: Объект DID документа.
            signature_hex: Подпись владельца DID над содержимым документа.
            
        Raises:
            LedgerError: Если подпись неверна.
        """
        did = did_doc.id
        
        # 1. Проверка существования (Idempotency)
        if did in self.state["dids"]:
            # В реальном блокчейне это было бы Update, здесь упростим
            print(f"[Ledger] Warning: DID {did} already exists. Updating...")

        # 2. Криптографическая проверка (Consensus Rule)
        # Реестр должен убедиться, что отправитель владеет приватным ключом от этого DID.
        # Это предотвращает захват чужих DID (Identity Theft).
        
        # Получаем публичный ключ, заявленный в самом документе (Self-Certification)
        # В полноценном PoA тут была бы проверка, что ключ принадлежит Валидатору,
        # но для DID-методов типа 'did:key' или 'did:ethr' проверка идет по самому документу.
        public_key = did_doc.retrieve_verification_key(purpose="authentication")
        
        if not public_key:
            raise LedgerError("No authentication key found in DID Document")

        # Проверяем, что документ подписан этим ключом
        # Важно: подписываем данные без поля 'proof' (если оно там есть), но здесь подпись отдельно
        is_valid = CryptoService.verify_signature(
            did_doc.to_dict(), 
            signature_hex, 
            public_key
        )

        if not is_valid:
            raise LedgerError(f"Invalid signature for DID {did}. Registration rejected.")

        # 3. Фиксация состояния (Write)
        self.state["dids"][did] = did_doc.to_dict()
        self._save_state_to_disk(self.state)
        
        print(f"[Ledger] Success: DID {did} anchored in block.")
        return True

    def resolve_did(self, did: str) -> Optional[DIDDocument]:
        """
        Разрешение DID (Resolution).
        Эквивалент GET-запроса к ноде блокчейна.
        """
        doc_data = self.state["dids"].get(did)
        if not doc_data:
            return None
        
        return DIDDocument.from_dict(doc_data)

    # --- 2. Schema Registry Functions ---

    def register_schema(self, schema: Dict[str, Any], issuer_did: str, signature: str) -> str:
        """
        Публикация схемы данных (Credential Definition).
        """
        # Проверяем, что Issuer существует в реестре
        issuer_doc = self.resolve_did(issuer_did)
        if not issuer_doc:
            raise LedgerError("Issuer DID not found")

        # Проверяем подпись Эмитента (он авторизует эту схему)
        pub_key = issuer_doc.retrieve_verification_key()
        if not CryptoService.verify_signature(schema, signature, pub_key):
            raise LedgerError("Invalid schema signature")

        # Генерируем ID схемы (обычно это хэш или UUID)
        schema_id = schema.get("id") or f"schema:{CryptoService.hash_object(schema)[:16]}"
        schema["id"] = schema_id
        
        self.state["schemas"][schema_id] = schema
        self._save_state_to_disk(self.state)
        
        print(f"[Ledger] Schema {schema_id} registered.")
        return schema_id

    def get_schema(self, schema_id: str) -> Optional[Dict[str, Any]]:
        return self.state["schemas"].get(schema_id)

