# frozen_string_literal: true

module JWE
  module Alg
    # Direct (no-op) key encryption algorithm.
    class Dir
      attr_accessor :key

      def self.valid_key?(key, _operation = nil)
        key.respond_to?(:to_str)
      end

      def initialize(key)
        self.key = key
      end

      def encrypt(_cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :encrypt)

        ''
      end

      def decrypt(_encrypted_cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :decrypt)

        key
      end
    end
  end
end
