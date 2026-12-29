# frozen_string_literal: true

module JWE
  module Alg
    # RSA-OAEP key encryption algorithm.
    class RsaOaep
      attr_accessor :key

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

        key.public_encrypt(cek, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
      end

      def decrypt(encrypted_cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :decrypt)

        key.private_decrypt(encrypted_cek, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
      end
    end
  end
end
