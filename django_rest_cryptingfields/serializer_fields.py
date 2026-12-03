# From github.com/DentalEMR/django_rest_cryptingfields at 86c6cf0c, rebuilt on dmr_crypto.KeyCzarAESCrypter.
#
# The MIT License (MIT)
#
# Copyright (c) 2015 Russell Morley
#
# Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
# documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
# rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
# Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
# WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
# COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
# OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

from keyczar import errors
from rest_framework import serializers

from dmr_crypto import KeyCzarAESCrypter


class Crypter(KeyCzarAESCrypter):
  """KeyCzarAESCrypter whose decrypt raises instead of returning the value unchanged."""

  def decrypt(self, value):
    return self.crypter.Decrypt(value)


class CryptingCharField(serializers.CharField):
  """Encrypts on deserialization and decrypts on serialization. max_length and min_length apply to the plain value."""

  def __init__(self, key_string, **kwargs):
    self._max_length = kwargs.pop('max_length', None)
    self._min_length = kwargs.pop('min_length', None)
    super(CryptingCharField, self).__init__(**kwargs)
    self.crypter = Crypter(key_string)

  def to_representation(self, value):
    if value is not None and len(value) > 0:
      try:
        value = self.crypter.decrypt(value)
      except errors.Base64DecodingError:
        # Unencrypted defaults are returned as they are.
        pass
    return super(CryptingCharField, self).to_representation(value)

  def to_internal_value(self, data):
    if self._max_length is not None and len(data) > self._max_length:
      raise serializers.ValidationError(u'Data length of {} greater than max_length of {}'.format(len(data), self._max_length))
    if self._min_length is not None and len(data) < self._min_length:
      raise serializers.ValidationError(u'Data length of {} smaller than max_length of {}'.format(len(data), self._min_length))
    value = super(CryptingCharField, self).to_internal_value(data)
    return self.crypter.encrypt(value)
