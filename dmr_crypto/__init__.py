import json
import logging

from keyczar import keyczar
from keyczar import keyinfo
from keyczar import keys
from keyczar import readers

logger = logging.getLogger(__name__)


class KeyCzarAESCrypter(object):
  """AES crypter for a key stored as keyczar JSON. decrypt returns the value unchanged when it can't decrypt it."""

  def __init__(self, key):
    reader = readers.StaticKeyReader(keys.AesKey.Read(key), keyinfo.DECRYPT_AND_ENCRYPT)
    self.crypter = keyczar.Crypter(reader)

  @classmethod
  def generate_key(cls):
    return json.loads(str(keys.AesKey.Generate(size=256)))

  def generate_encrypted_key(self):
    return self.encrypt(str(keys.AesKey.Generate(size=256)))

  def decrypt(self, value, ctxmsg=None):
    if value != "":
      try:
        return self.crypter.Decrypt(value)
      except Exception as e:
        if ctxmsg:
          logger.error(ctxmsg)
        logger.error(e, exc_info=True, extra={"stack": True})
    return value

  def encrypt(self, data):
    return self.crypter.Encrypt(data)
