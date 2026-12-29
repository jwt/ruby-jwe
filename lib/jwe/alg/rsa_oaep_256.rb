# frozen_string_literal: true

module JWE
  module Alg
    # RSA-OAEP-256 key encryption algorithm.
    class RsaOaep256
      attr_accessor :key

      def self.valid_key?(key, operation)
        return false if key.is_a?(String)

        case operation
        when :encrypt then key.respond_to?(:encrypt)
        when :decrypt then key.respond_to?(:decrypt)
        end
      end

      def initialize(key)
        self.key = key
      end

      def encrypt(cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :encrypt)

        key.encrypt(cek, { rsa_padding_mode: 'oaep', rsa_oaep_md: 'sha256' })
      end

      def decrypt(encrypted_cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :decrypt)

        key.decrypt(encrypted_cek, { rsa_padding_mode: 'oaep', rsa_oaep_md: 'sha256' })
      end
    end
  end
end
