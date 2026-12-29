# frozen_string_literal: true

require 'jwe/alg/a128_kw'
require 'jwe/alg/a192_kw'
require 'jwe/alg/a256_kw'
require 'jwe/alg/dir'
require 'jwe/alg/rsa_oaep'
require 'jwe/alg/rsa_oaep_256' if OpenSSL::VERSION >= '3.0'
require 'jwe/alg/rsa15'

module JWE
  # Key encryption algorithms namespace
  module Alg
    def self.for(alg)
      const_get(JWE.param_to_class_name(alg))
    rescue NameError
      raise NotImplementedError.new("Unsupported alg type: #{alg}")
    end

    def self.encrypt_cek(alg, key, cek)
      klass = self.for(alg)
      validate_key!(klass, key, :encrypt)
      klass.new(key).encrypt(cek)
    end

    def self.decrypt_cek(alg, key, encrypted_cek, cek_length: nil)
      klass = self.for(alg)
      validate_key!(klass, key, :decrypt)
      algorithm = klass.new(key)
      algorithm.cek_length = cek_length if cek_length && algorithm.respond_to?(:cek_length=)
      algorithm.decrypt(encrypted_cek)
    end

    def self.validate_key!(klass, key, operation)
      return unless klass.respond_to?(:valid_key?)
      return if klass.valid_key?(key, operation)

      raise ArgumentError, 'Invalid key type for the specified algorithm'
    end
  end
end
