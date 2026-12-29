# frozen_string_literal: true

require 'jwe/enc/cipher'

module JWE
  module Alg
    # Generic AES Key Wrapping algorithm for any key size.
    module AesKw
      attr_accessor :key, :iv

      def self.included(base)
        base.extend(ClassMethods)
      end

      # Class-level key validation for AES Key Wrap algorithms.
      module ClassMethods
        def valid_key?(key, _operation = nil)
          key.respond_to?(:to_str)
        end
      end

      def initialize(key = nil, iv = "\xA6\xA6\xA6\xA6\xA6\xA6\xA6\xA6")
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key)

        self.iv = iv.b
        self.key = key.b
      end

      def encrypt(cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :encrypt)

        a = iv
        r = cek.b.scan(/.{8}/m)

        6.times do |j|
          a, r = kw_encrypt_round(j, a, r)
        end

        ([a] + r).join
      end

      def kw_encrypt_round(j, a, r)
        r.length.times do |i|
          b = encrypt_round(a + r[i]).chars

          a, r[i] = a_ri(b)

          a = xor(a, (r.length * j) + i + 1)
        end

        [a, r]
      end

      def decrypt(encrypted_cek)
        raise ArgumentError, 'Invalid key type for the specified algorithm' unless self.class.valid_key?(key, :decrypt)

        c = encrypted_cek.b.scan(/.{8}/m)
        a, *r = c

        5.downto(0) do |j|
          a, r = kw_decrypt_round(j, a, r)
        end

        raise StandardError.new('The encrypted key has been tampered. Do not use this key.') if a != iv

        r.join
      end

      def kw_decrypt_round(j, a, r)
        r.length.downto(1) do |i|
          a = xor(a, (r.length * j) + i)

          b = decrypt_round(a + r[i - 1]).chars

          a, r[i - 1] = a_ri(b)
        end

        [a, r]
      end

      def a_ri(b)
        [b.first(8).join, b.last(8).join]
      end

      def cipher
        @cipher ||= Enc::Cipher.for(cipher_name)
      end

      def encrypt_round(data)
        cipher.encrypt
        cipher.key = key
        cipher.padding = 0
        cipher.update(data) + cipher.final
      end

      def decrypt_round(data)
        cipher.decrypt
        cipher.key = key
        cipher.padding = 0
        cipher.update(data) + cipher.final
      end

      def xor(data, t)
        t = ([0] * (data.length - 1)) + [t]
        data = data.chars.map(&:ord)

        data.zip(t).map { |a, b| (a ^ b).chr }.join
      end
    end
  end
end
