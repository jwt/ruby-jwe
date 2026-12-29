# frozen_string_literal: true

require 'jwe/alg/dir'
require 'jwe/alg/rsa_oaep'
require 'jwe/alg/rsa15'
require 'jwe/alg/a128_kw'
require 'jwe/alg/a192_kw'
require 'jwe/alg/a256_kw'
require 'openssl'

describe JWE::Alg do
  describe '.for' do
    it 'returns a class for the specified alg' do
      expect(JWE::Alg.for('RSA-OAEP')).to eq JWE::Alg::RsaOaep
    end

    it 'raises an error for a not-implemented alg' do
      expect { JWE::Alg.for('ERSA-4096-MAGIC') }.to raise_error(JWE::NotImplementedError)
    end
  end

  describe 'key validation' do
    let(:shared_secret) { '0123456789abcdef' }
    let(:rsa_key) { OpenSSL::PKey::RSA.new File.read("#{File.dirname(__FILE__)}/../keys/rsa.pem") }

    it 'accepts duck-typed RSA key proxies' do
      underlying_key = rsa_key
      proxy = Object.new
      proxy.define_singleton_method(:public_encrypt) { |data, padding| underlying_key.public_encrypt(data, padding) }
      proxy.define_singleton_method(:private_decrypt) { |data, padding| underlying_key.private_decrypt(data, padding) }

      encrypted = JWE::Alg.encrypt_cek('RSA-OAEP', proxy, 'random key')
      expect(JWE::Alg.decrypt_cek('RSA-OAEP', proxy, encrypted)).to eq 'random key'
    end

    it 'rejects a String key for RSA algorithms without leaking the key' do
      expect { JWE::Alg.decrypt_cek('RSA-OAEP', shared_secret, 'data') }.to raise_error(ArgumentError) do |error|
        expect(error.message).to_not include(shared_secret)
      end
      expect { JWE::Alg::RsaOaep.new(shared_secret).decrypt('data') }.to raise_error(ArgumentError) do |error|
        expect(error.message).to_not include(shared_secret)
      end
      expect { JWE::Alg::Rsa15.new(shared_secret).decrypt('data') }.to raise_error(ArgumentError) do |error|
        expect(error.message).to_not include(shared_secret)
      end
    end

    it 'rejects an RSA key for symmetric algorithms' do
      expect { JWE::Alg.decrypt_cek('dir', rsa_key, '') }.to raise_error(ArgumentError)
      expect { JWE::Alg.decrypt_cek('A128KW', rsa_key, '1234567812345678') }.to raise_error(ArgumentError)
      expect { JWE::Alg::A128kw.new(rsa_key) }.to raise_error(ArgumentError)
      expect { JWE::Alg::Dir.new(rsa_key).decrypt('') }.to raise_error(ArgumentError)
    end
  end
end

describe JWE::Alg::Dir do
  # The direct encryption method does not Encrypt the CEK.
  # When building the final JWE object, the "Encrypted CEK" part is left blank

  describe '#encrypt' do
    it 'returns an empty string' do
      expect(JWE::Alg::Dir.new('whatever').encrypt('any')).to eq ''
    end
  end

  describe '#decrypt' do
    it 'returns the original key' do
      expect(JWE::Alg::Dir.new('whatever').decrypt('any')).to eq 'whatever'
    end
  end
end

key_path = "#{File.dirname(__FILE__)}/../keys/rsa.pem"
key = OpenSSL::PKey::RSA.new File.read(key_path)

describe JWE::Alg::RsaOaep do
  let(:alg) { JWE::Alg::RsaOaep.new(key) }

  describe '#encrypt' do
    it 'returns an encrypted string' do
      expect(alg.encrypt('random key')).to_not eq 'random key'
    end
  end

  it 'decrypts the encrypted key to the original key' do
    ciphertext = alg.encrypt('random key')
    expect(alg.decrypt(ciphertext)).to eq 'random key'
  end
end

if OpenSSL::VERSION >= '3.0'
  describe JWE::Alg::RsaOaep256 do
    let(:alg) { JWE::Alg::RsaOaep256.new(key) }

    describe '#encrypt' do
      it 'returns an encrypted string' do
        expect(alg.encrypt('random key')).to_not eq 'random key'
      end
    end

    it 'decrypts the encrypted key to the original key' do
      ciphertext = alg.encrypt('random key')
      expect(alg.decrypt(ciphertext)).to eq 'random key'
    end
  end
else
  describe JWE::Alg do
    it 'raises an error for rsa-oaep-256 if openssl < 3.0' do
      expect { JWE::Alg.for('rsa-oaep-256') }.to raise_error(JWE::NotImplementedError)
    end
  end
end

describe JWE::Alg::Rsa15 do
  let(:alg) { JWE::Alg::Rsa15.new(key) }

  describe '#encrypt' do
    it 'returns an encrypted string' do
      expect(alg.encrypt('random key')).to_not eq 'random key'
    end
  end

  it 'decrypts the encrypted key to the original key' do
    ciphertext = alg.encrypt('random key')
    expect(alg.decrypt(ciphertext)).to eq 'random key'
  end

  context 'when the expected CEK length is known' do
    let(:cek) { SecureRandom.random_bytes(16) }

    before { alg.cek_length = 16 }

    it 'decrypts the encrypted key to the original key' do
      expect(alg.decrypt(alg.encrypt(cek))).to eq cek
    end

    it 'returns a random CEK of the expected length when unwrapping fails' do
      malformed = "\x00".b * (key.n.num_bits / 8)
      result = alg.decrypt(malformed)

      expect(result.bytesize).to eq 16
      expect(alg.decrypt(malformed)).to_not eq result
    end

    it 'returns a random CEK of the expected length when the unwrapped key has the wrong length' do
      result = alg.decrypt(alg.encrypt(SecureRandom.random_bytes(32)))

      expect(result.bytesize).to eq 16
    end
  end
end

[
  JWE::Alg::A128kw,
  JWE::Alg::A192kw,
  JWE::Alg::A256kw
].each_with_index do |klass, i|
  describe klass do
    let(:kek) { SecureRandom.random_bytes(16 + (i * 8)) }
    let(:cek) { SecureRandom.random_bytes(32) }
    let(:alg) { klass.new(kek) }

    describe '#encrypt' do
      it 'returns an encrypted string' do
        expect(alg.encrypt(cek)).to_not eq cek
      end
    end

    it 'decrypts the encrypted key to the original key' do
      ciphertext = alg.encrypt(cek)
      expect(alg.decrypt(ciphertext)).to eq cek
    end

    it 'raises when trying to decrypt tampered keys' do
      alg = klass.new(kek, "\xA7\xA7\xA7\xA7\xA6\xA6\xA6\xA6")
      ciphertext = alg.encrypt(cek)

      bad_alg = klass.new(kek, "\xA7\xA7\xA7\xA7\xA7\xA7\xA7\xA7")
      expect { bad_alg.decrypt(ciphertext) }.to raise_error(StandardError)
    end
  end
end
