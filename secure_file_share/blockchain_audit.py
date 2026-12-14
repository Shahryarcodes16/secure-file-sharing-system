"""
Simple Blockchain-style Audit Log for File Sharing Events.
Each block contains previous hash + event data + own hash.
"""

import hashlib
import json
from datetime import datetime, timezone
from typing import List, Dict, Optional


class Block:
    def __init__(self, index: int, timestamp: str, data: Dict, previous_hash: str):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self) -> str:
        block_string = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()

    def to_dict(self) -> Dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "hash": self.hash
        }


class AuditBlockchain:
    def __init__(self):
        self.chain: List[Block] = []
        self.create_genesis_block()

    def create_genesis_block(self):
        genesis = Block(
            index=0,
            timestamp=datetime.now(timezone.utc).isoformat(),
            data={"event": "GENESIS", "message": "Secure File Sharing Audit Chain initialized"},
            previous_hash="0" * 64
        )
        self.chain.append(genesis)

    def get_latest_block(self) -> Block:
        return self.chain[-1]

    def add_file_sharing_event(
        self,
        sender: str,
        receiver: str,
        filename: str,
        file_hash: str,
        cipher_used: str = "AES-GCM",
        extra: Optional[Dict] = None
    ) -> Block:
        """Record a file-sharing event as a new block."""
        data = {
            "event": "FILE_SHARE",
            "sender": sender,
            "receiver": receiver,
            "filename": filename,
            "file_hash": file_hash,
            "cipher": cipher_used,
            "extra": extra or {}
        }
        previous = self.get_latest_block()
        new_block = Block(
            index=previous.index + 1,
            timestamp=datetime.now(timezone.utc).isoformat(),
            data=data,
            previous_hash=previous.hash
        )
        self.chain.append(new_block)
        return new_block

    def is_chain_valid(self) -> tuple[bool, str]:
        """Validate the entire chain. Returns (is_valid, message)."""
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            # Recalculate hash
            if current.hash != current.calculate_hash():
                return False, f"Block {i} has been tampered (hash mismatch)"

            # Check link
            if current.previous_hash != previous.hash:
                return False, f"Block {i} is not properly linked to previous block"

        return True, "Chain is valid. No tampering detected."

    def get_chain_summary(self) -> List[Dict]:
        return [block.to_dict() for block in self.chain]

    def tamper_block(self, index: int, new_data: Dict):
        """For demonstration: deliberately modify a block to show detection."""
        if 0 < index < len(self.chain):
            self.chain[index].data = new_data
            # Note: we intentionally do NOT recalculate hash so validation fails


# Global instance for the application
audit_chain = AuditBlockchain()
