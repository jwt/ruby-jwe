# frozen_string_literal: true

require 'jwe/enc/cipher'

module JWE
  module Enc
    # Abstract AES in Block cipher mode, with message signature for different key sizes.
    module AesCbcHs
      attr_writer :cek, :iv, :tag

      def initialize(cek = nil, iv = nil)
        self.iv = iv
        self.cek = cek
      end

      def encrypt(cleartext, authenticated_data)
        raise JWE::BadCEK.new("The supplied key is invalid. Required length: #{key_length}") if cek.bytesize != key_length

        ciphertext = cipher_round(:encrypt, iv, cleartext)

        signature = generate_tag(authenticated_data, iv, ciphertext)
        self.tag = signature

        ciphertext
      end

      def decrypt(ciphertext, authenticated_data)
        raise JWE::BadCEK, "The supplied key is invalid. Required length: #{key_length}" if cek.bytesize != key_length

        signature = generate_tag(authenticated_data, iv, ciphertext)
        raise JWE::InvalidData, 'Authentication tag verification failed' unless tag_matches?(signature)

        cipher_round(:decrypt, iv, ciphertext)
      rescue OpenSSL::Cipher::CipherError
        raise JWE::InvalidData, 'Invalid ciphertext or authentication tag'
      end

      def cipher_round(direction, iv, data)
        cipher.send(direction)
        cipher.key = enc_key
        cipher.iv = iv

        cipher.update(data) + cipher.final
      end

      def generate_tag(authenticated_data, iv, ciphertext)
        length = [authenticated_data.length * 8].pack('Q>') # 64bit big endian
        to_sign = authenticated_data + iv + ciphertext + length
        signature = OpenSSL::HMAC.digest(OpenSSL::Digest.new(hash_name), mac_key, to_sign)

        signature[0...mac_key.length]
      end

      # Examines every byte, as String#== can return at the first difference.
      def tag_matches?(signature)
        return false if signature.bytesize != tag.bytesize
        return OpenSSL.fixed_length_secure_compare(signature, tag) if OpenSSL.respond_to?(:fixed_length_secure_compare)

        signature.bytes.zip(tag.bytes).reduce(0) { |diff, (a, b)| diff | (a ^ b) }.zero?
      end

      def iv
        @iv ||= SecureRandom.random_bytes(16)
      end

      def cek
        @cek ||= SecureRandom.random_bytes(key_length)
      end

      def mac_key
        cek.b[0...(key_length / 2)]
      end

      def enc_key
        cek.b[(key_length / 2)..-1]
      end

      def cipher
        @cipher ||= Cipher.for(cipher_name)
      end

      def tag
        @tag || ''
      end

      def self.included(base)
        base.extend(ClassMethods)
      end

      # Provides availability checks for Key Encryption algorithms
      module ClassMethods
        def available?
          new.cipher
          true
        rescue JWE::NotImplementedError
          false
        end
      end
    end
  end
end
