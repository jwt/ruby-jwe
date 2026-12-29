# frozen_string_literal: true

require 'zlib'

module JWE
  module Zip
    # Deflate algorithm.
    class Def
      # Upper bound for the size of decompressed content, guarding against
      # decompression bombs.
      MAX_DECOMPRESSED_SIZE = 1024 * 1024

      # Feed compressed data in bounded slices so engines that buffer the full
      # expansion of each inflate call (such as JRuby) cannot allocate unbounded
      # memory before the size check runs. At DEFLATE's maximum ~1032:1 ratio,
      # 1 KiB expands to at most ~1 MiB per step.
      INPUT_CHUNK_SIZE = 1024

      def compress(payload)
        zlib = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS)
        zlib.deflate(payload, Zlib::FINISH)
      end

      # Was using RFC 1950 instead of 1951.
      def decompress(payload)
        decompress_bounded(payload, Zlib::MAX_WBITS)

      # Keeping compatibility for old encoded tokens
      rescue Zlib::DataError
        decompress_bounded(payload, -Zlib::MAX_WBITS)
      end

      private

      def decompress_bounded(payload, window_bits)
        inflater = Zlib::Inflate.new(window_bits)
        output = String.new(encoding: Encoding::BINARY)

        inflate_chunks(inflater, payload, output)
        append_bounded(output, inflater.finish)

        output
      ensure
        inflater.close if inflater && !inflater.closed?
      end

      def inflate_chunks(inflater, payload, output)
        offset = 0
        total_bytes = payload.bytesize

        while offset < total_bytes
          slice = payload.byteslice(offset, INPUT_CHUNK_SIZE)
          offset += slice.bytesize
          inflater.inflate(slice) { |chunk| append_bounded(output, chunk) }
          break if inflater.finished?
        end
      end

      def append_bounded(output, chunk)
        raise JWE::InvalidData, 'Decompressed content exceeds the maximum size' if chunk.bytesize > MAX_DECOMPRESSED_SIZE - output.bytesize

        output << chunk
      end
    end
  end
end
