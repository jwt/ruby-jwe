# frozen_string_literal: true

require 'delegate'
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

    it 'accepts string-like keys for symmetric algorithms' do
      %w[dir A128KW].each do |alg|
        encrypted = JWE.encrypt('payload', SimpleDelegator.new(shared_secret), alg: alg)
        expect(JWE.decrypt(encrypted, SimpleDelegator.new(shared_secret))).to eq 'payload'
      end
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
    let(:modulus_size) { (key.n.num_bits + 7) / 8 }

    before { alg.cek_length = 16 }

    def raw_encrypt(block)
      alg.key.public_encrypt(block, OpenSSL::PKey::RSA::NO_PADDING).b.rjust(modulus_size, "\x00".b)
    end

    it 'decrypts the encrypted key to the original key' do
      expect(alg.decrypt(alg.encrypt(cek))).to eq cek
    end

    it 'decrypts a CEK containing null bytes' do
      cek_with_nulls = "\x00\x01\x00\x02\x03\x00\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x00".b
      expect(alg.decrypt(alg.encrypt(cek_with_nulls))).to eq cek_with_nulls
    end

    it 'returns a random CEK of the expected length when unwrapping fails' do
      malformed = "\x00".b * modulus_size
      result = alg.decrypt(malformed)

      expect(result.bytesize).to eq 16
      expect(alg.decrypt(malformed)).to_not eq result
    end

    it 'returns a random CEK of the expected length when the unwrapped key has the wrong length' do
      result = alg.decrypt(alg.encrypt(SecureRandom.random_bytes(32)))

      expect(result.bytesize).to eq 16
    end

    it 'rejects blocks with invalid PKCS#1 v1.5 padding structure' do
      ps_len = modulus_size - 16 - 3
      valid_ps = "\xff".b * ps_len
      ps_with_zero = ("\xff".b * (ps_len - 1)) + "\x00".b

      invalid_blocks = [
        "\x01\x02".b + valid_ps + "\x00".b + cek,       # bad leading byte
        "\x00\x03".b + valid_ps + "\x00".b + cek,       # bad block type
        "\x00\x02".b + ps_with_zero + "\x00".b + cek,   # zero byte in PS
        "\x00\x02".b + valid_ps + "\x01".b + cek        # non-zero separator
      ]

      invalid_blocks.each do |block|
        result = alg.decrypt(raw_encrypt(block))
        expect(result.bytesize).to eq 16
        expect(result).to_not eq cek
      end
    end

    it 'returns a random CEK for out-of-range or wrong-length ciphertexts' do
      [
        "\xff".b * modulus_size,
        "\x01".b * (modulus_size - 1),
        ''
      ].each do |ciphertext|
        result = alg.decrypt(ciphertext)
        expect(result.bytesize).to eq 16
      end
    end

    it 'does not raise exceptions internally on non-conformant blocks' do
      ps_len = modulus_size - 16 - 3
      non_conformant = raw_encrypt("\x00\x03".b + ("\xff".b * ps_len) + "\x00".b + cek)
      zero_block = "\x00".b * modulus_size
      wrong_length = alg.encrypt(SecureRandom.random_bytes(32))
      out_of_range = "\xff".b * modulus_size

      raises = []
      trace = TracePoint.new(:raise) { |tp| raises << tp.raised_exception }
      trace.enable do
        [non_conformant, zero_block, wrong_length, out_of_range].each do |ciphertext|
          alg.decrypt(ciphertext)
        end
      end

      expect(raises).to be_empty
    end

    it 'still supports duck-typed RSA key proxies' do
      underlying_key = alg.key
      proxy = Object.new
      proxy.define_singleton_method(:n) { underlying_key.n }
      proxy.define_singleton_method(:private_decrypt) { |data| underlying_key.private_decrypt(data) }

      proxy_alg = JWE::Alg::Rsa15.new(proxy)
      proxy_alg.cek_length = 16

      expect(proxy_alg.decrypt(alg.encrypt(cek))).to eq cek
      expect(proxy_alg.decrypt("\x00".b * modulus_size).bytesize).to eq 16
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
