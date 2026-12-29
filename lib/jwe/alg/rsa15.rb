# frozen_string_literal: true

module JWE
  module Alg
    # RSA RSA with PKCS1 v1.5 algorithm.
    class Rsa15
      attr_accessor :key

      # Expected length of the content encryption key. When set, decryption
      # failures are masked with a random CEK of this length (implicit
      # rejection, RFC 7516 section 11.5), so a malformed encrypted key is
      # indistinguishable from a failed content authentication.
      attr_accessor :cek_length

      def self.valid_key?(key, operation)
        return false if key.is_a?(String)

        case operation
        when :encrypt then key.respond_to?(:public_encrypt)
        when :decrypt then key.respond_to?(:private_decrypt)
        end
      end

      def initialize(key)
        self.key = key
      end

      def encrypt(cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :encrypt)

        key.public_encrypt(cek)
      end

      def decrypt(encrypted_cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :decrypt)
        return key.private_decrypt(encrypted_cek) if cek_length.nil?

        fallback_cek = SecureRandom.random_bytes(cek_length)
        return unwrap_constant_time(encrypted_cek, fallback_cek) if key.is_a?(OpenSSL::PKey::RSA)

        unwrap_legacy(encrypted_cek, fallback_cek)
      end

      private

      def unwrap_constant_time(encrypted_cek, fallback_cek)
        modulus_size = (key.n.num_bits + 7) / 8
        return fallback_cek unless valid_ciphertext?(encrypted_cek, modulus_size)

        block = raw_decrypt(encrypted_cek, modulus_size)
        return fallback_cek unless block

        select_cek(block, fallback_cek, modulus_size - cek_length - 1)
      end

      def valid_ciphertext?(encrypted_cek, modulus_size)
        return false if modulus_size < cek_length + 11
        return false unless encrypted_cek.bytesize == modulus_size

        OpenSSL::BN.new(encrypted_cek, 2) < key.n
      end

      def raw_decrypt(encrypted_cek, modulus_size)
        raw = key.private_decrypt(encrypted_cek, OpenSSL::PKey::RSA::NO_PADDING)
        return nil if raw.bytesize > modulus_size

        ("\x00".b * modulus_size).concat(raw.b).byteslice(-modulus_size, modulus_size)
      rescue OpenSSL::PKey::PKeyError
        nil
      end

      def select_cek(block, fallback_cek, separator_index)
        mask = padding_valid_mask(block, separator_index)
        inv_mask = mask ^ 0xff

        result = "\x00".b * cek_length
        cek_length.times do |idx|
          candidate = block.getbyte(separator_index + 1 + idx)
          fallback = fallback_cek.getbyte(idx)
          result.setbyte(idx, (mask & candidate) | (inv_mask & fallback))
        end
        result
      end

      def padding_valid_mask(block, separator_index)
        bad = block.getbyte(0) | (block.getbyte(1) ^ 0x02) | block.getbyte(separator_index)

        (2...separator_index).each do |idx|
          bad |= ((block.getbyte(idx) - 1) >> 8) & 1
        end

        ((bad - 1) >> 8) & 0xff
      end

      def unwrap_legacy(encrypted_cek, fallback_cek)
        cek = key.private_decrypt(encrypted_cek)
        cek.bytesize == cek_length ? cek : fallback_cek
      rescue OpenSSL::PKey::PKeyError
        fallback_cek
      end
    end
  end
end
