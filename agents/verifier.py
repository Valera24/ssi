import time
from typing import Dict, Any, List

from agents.base import IdentityAgent
from core.models import VerifiablePresentation, PresentationRequest, DIDDocument
from core.crypto import CryptoService
from infrastructure.ledger import LedgerService

class VerifierAgent(IdentityAgent):
    """
    Агент Верификатора (Service Provider).
    Реализует:
    1. Создание запросов (Presentation Request) с Nonce.
    2. Полный цикл проверки (Resolution -> Crypto -> Policy).
    3. Авторизацию (ABAC).
    """

    def __init__(self, ledger: LedgerService, domain: str, name: str = "Verifier"):
        super().__init__(ledger, name)
        self.domain = domain
        # Кэш использованных Nonce для защиты от Replay Attack
        # В реальной системе это Redis с TTL
        self._active_nonces: Dict[str, float] = {}
        
        # Белый список доверенных эмитентов (Trust Anchors)
        self.trusted_issuers: List[str] = []

    def add_trusted_issuer(self, issuer_did: str):
        """Добавление Эмитента в белый список (Governance)."""
        self.trusted_issuers.append(issuer_did)

    def create_request(self, schema_uri: str, reason: str = "Login") -> PresentationRequest:
        """
        Алгоритм 2.4.3 (Шаг 1).
        Генерация запроса с уникальным Nonce.
        """
        req = PresentationRequest.create_simple_request(schema_uri, reason)
        req.domain = self.domain
        
        # Сохраняем nonce (срок жизни 5 минут)
        self._active_nonces[req.nonce] = time.time()
        
        print(f"[{self.name}] Created Presentation Request. Nonce: {req.nonce[:8]}...")
        return req

    def verify_presentation(self, vp: VerifiablePresentation) -> bool:
        """
        Алгоритм 2.4.3 (Шаги 3, 4, 5).
        Основная функция проверки.
        
        Returns:
            bool: Access Granted / Denied.
        """
        print(f"[{self.name}] Verifying presentation from {vp.holder[:15]}...")

        # --- 1. Проверка Nonce и Timestamp (Freshness) ---
        if vp.nonce not in self._active_nonces:
            print(f"[{self.name}] ERROR: Invalid or expired Nonce (Replay Attack?)")
            return False
        
        # Удаляем nonce (One-time use)
        del self._active_nonces[vp.nonce]

        # Проверка времени генерации VP (допустим, не старше 5 минут)
        # Это проверка той самой Тау (tau) из формулы
        if time.time() - vp.issuance_date > 300:
            print(f"[{self.name}] ERROR: Presentation expired (Timestamp check failed)")
            return False

        # --- 2. Резолюция ключей (Resolution) ---
        # Нам нужно найти публичные ключи для Владельца и Эмитента
        holder_doc = self.ledger.resolve_did(vp.holder)
        if not holder_doc:
            print(f"[{self.name}] ERROR: Cannot resolve Holder DID {vp.holder}")
            return False

        # --- 3. Проверка подписи Владельца (Proof of Possession) ---
        # Подтверждаем, что отправитель владеет ключом от DID
        holder_key = holder_doc.retrieve_verification_key("authentication")
        if not holder_key:
            print(f"[{self.name}] ERROR: Holder DID has no authentication key")
            return False

        # Отделяем подпись от данных для проверки
        vp_data = vp.to_dict()
        proof = vp_data.pop("proof", None)
        
        if not proof or not CryptoService.verify_signature(vp_data, proof["jws"], holder_key):
            print(f"[{self.name}] ERROR: Invalid Holder Signature!")
            return False

        # --- 4. Проверка вложенных VC (Chain of Trust) ---
        for vc in vp.verifiable_credential:
            # А. Проверка доверия Эмитенту (Governance)
            if vc.issuer not in self.trusted_issuers:
                print(f"[{self.name}] ERROR: Issuer {vc.issuer} is not trusted!")
                return False

            # Б. Резолюция Эмитента
            issuer_doc = self.ledger.resolve_did(vc.issuer)
            if not issuer_doc:
                print(f"[{self.name}] ERROR: Cannot resolve Issuer DID")
                return False

            # В. Проверка подписи Эмитента (Integrity)
            issuer_key = issuer_doc.retrieve_verification_key("authentication") # Или assertionMethod
            
            vc_data = vc.to_dict()
            vc_proof = vc_data.pop("proof", None)
            
            if not vc_proof or not CryptoService.verify_signature(vc_data, vc_proof["jws"], issuer_key):
                print(f"[{self.name}] ERROR: Invalid Issuer Signature on VC!")
                return False
            
            # Г. Проверка сроков действия VC
            if not vc.is_valid_now():
                print(f"[{self.name}] ERROR: VC is expired or not yet valid!")
                return False
            
            # Д. Проверка привязки (Subject Binding)
            # VC должен быть выдан именно этому Holder-у, а не кому-то другому
            if vc.subject_did != vp.holder:
                print(f"[{self.name}] ERROR: VC belongs to {vc.subject_did}, but presented by {vp.holder}!")
                return False

        print(f"[{self.name}] SUCCESS: Verification complete. Access Granted.")
        return True