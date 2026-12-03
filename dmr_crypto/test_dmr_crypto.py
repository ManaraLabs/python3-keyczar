import json
import unittest

from keyczar import errors

from dmr_crypto import KeyCzarAESCrypter

try:
  import django
  from django.conf import settings
  if not settings.configured:
    settings.configure()
    django.setup()
  from rest_framework import serializers
except ImportError:
  serializers = None


def _new_crypter():
  return KeyCzarAESCrypter(json.dumps(KeyCzarAESCrypter.generate_key()))


class KeyCzarAESCrypterTest(unittest.TestCase):

  def test_round_trip(self):
    crypter = _new_crypter()
    self.assertEqual(crypter.decrypt(crypter.encrypt(u'José Ñúñez')), u'José Ñúñez')

  def test_generated_key_has_the_stored_fields(self):
    self.assertEqual(sorted(KeyCzarAESCrypter.generate_key()), ['aesKeyString', 'hmacKey', 'mode', 'size'])

  def test_encrypted_key_unwraps_to_a_usable_key(self):
    master = _new_crypter()
    practice = KeyCzarAESCrypter(master.decrypt(master.generate_encrypted_key()))
    self.assertEqual(practice.decrypt(practice.encrypt('Jane')), 'Jane')

  def test_value_it_cannot_decrypt_is_returned_unchanged(self):
    ciphertext = _new_crypter().encrypt('Jane')
    for value in [ciphertext, 'John', '12345', '']:
      self.assertEqual(_new_crypter().decrypt(value), value)


@unittest.skipIf(serializers is None, 'needs Django REST framework')
class CryptingFieldsTest(unittest.TestCase):

  def setUp(self):
    self.key = json.dumps(KeyCzarAESCrypter.generate_key())

  def test_crypter_decrypt_raises_instead_of_returning_the_value(self):
    from django_rest_cryptingfields.serializer_fields import Crypter
    crypter = Crypter(self.key)
    self.assertEqual(crypter.decrypt(crypter.encrypt('Jane')), 'Jane')
    with self.assertRaises(errors.Base64DecodingError):
      crypter.decrypt('12345')

  def test_crypter_reads_what_the_lenient_crypter_writes(self):
    from django_rest_cryptingfields.serializer_fields import Crypter
    self.assertEqual(Crypter(self.key).decrypt(KeyCzarAESCrypter(self.key).encrypt('Jane')), 'Jane')

  def test_field_encrypts_on_input_and_decrypts_on_output(self):
    from django_rest_cryptingfields.serializer_fields import Crypter, CryptingCharField
    field = CryptingCharField(key_string=self.key, max_length=4)
    stored = field.to_internal_value('Jane')
    self.assertNotEqual(stored, 'Jane')
    self.assertEqual(Crypter(self.key).decrypt(stored), 'Jane')
    self.assertEqual(field.to_representation(stored), 'Jane')

  def test_field_returns_an_unencrypted_default_as_it_is(self):
    from django_rest_cryptingfields.serializer_fields import CryptingCharField
    self.assertEqual(CryptingCharField(key_string=self.key).to_representation('12345'), '12345')

  def test_field_checks_length_before_encrypting(self):
    from django_rest_cryptingfields.serializer_fields import CryptingCharField
    with self.assertRaises(serializers.ValidationError):
      CryptingCharField(key_string=self.key, max_length=3).to_internal_value('Jane')
    with self.assertRaises(serializers.ValidationError):
      CryptingCharField(key_string=self.key, min_length=5).to_internal_value('Jane')


if __name__ == '__main__':
  unittest.main()
