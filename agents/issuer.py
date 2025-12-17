import time
from typing import Dict, Any, Optional

from agents.base import IdentityAgent
from core.crypto import create_proof
from core.models import VerifiableCredential

class IssuerAgent(IdentityAgent):
    """
    Агент Эмитента.
    Наследует базовые функции IdentityAgent (ключи, DID) и добавляет
    функции управления схемами и эмиссии.
    """

    def setup(self):
        """Просто вызывает базовый метод регистрации."""
        return self.create_and_register_did()

    def publish_schema(self, schema_name: str, attributes: list[str]) -> str:
        """Публикация схемы данных."""
        if not self.did:
            raise RuntimeError("Issuer not initialized.")

        schema = {
            "name": schema_name,
            "version": "1.0",
            "attrNames": attributes,
            "issuer": self.did,
            "created": time.time()
        }
        
        # Используем метод родителя для подписи
        signature = self.sign_payload(schema)
        
        # Регистрируем
        schema_id = self.ledger.register_schema(schema, self.did, signature)
        print(f"[{self.name}] Schema published: {schema_name} -> {schema_id}")
        return schema_id

    def issue_credential(
        self, 
        holder_did: str, 
        claims: Dict[str, Any], 
        schema_id: Optional[str] = None
    ) -> VerifiableCredential:
        """
        Алгоритм 2.4.2 (Протокол эмиссии).
        """
        if not self.did:
            raise RuntimeError("Issuer not initialized.")

        print(f"[{self.name}] Issuing credential for {holder_did[:15]}...")

        # 1. Формирование тела VC
        vc = VerifiableCredential(
            id="", # Авто-генерация
            issuer=self.did,
            credential_subject=claims, 
            credential_schema={"id": schema_id, "type": "JsonSchemaValidator2018"} if schema_id else None
        )
        vc.subject_did = holder_did # Сеттер из models.py

        # 2. Создание Proof
        # Ссылка на конкретный ключ в DID Doc
        key_id = f"{self.did}#key-1"
        
        proof = create_proof(
            data=vc.to_dict(), 
            private_key_hex=self._private_key, 
            verification_method=key_id
        )
        
        vc.proof = proof
        print(f"[{self.name}] Credential issued: {vc.id}")
        return vc