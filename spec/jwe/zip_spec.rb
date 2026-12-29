# frozen_string_literal: true

require 'jwe/zip/def'

describe JWE::Zip do
  describe '.for' do
    it 'returns a class for the specified zip' do
      expect(JWE::Zip.for('DEF')).to eq JWE::Zip::Def
    end

    it 'raises an error for a not-implemented zip' do
      expect { JWE::Zip.for('BZIP2+JPG') }.to raise_error(JWE::NotImplementedError)
    end
  end
end

describe JWE::Zip::Def do
  context 'with the original payload' do
    it 'deflates and inflates to original payload' do
      deflate = JWE::Zip::Def.new
      deflated = deflate.compress('hello world')
      expect(deflate.decompress(deflated)).to eq 'hello world'
    end

    it 'deflates and inflates an empty payload' do
      deflate = JWE::Zip::Def.new
      deflated = deflate.compress('')
      expect(deflate.decompress(deflated)).to eq ''
    end

    it 'deflates and inflates a large payload' do
      deflate = JWE::Zip::Def.new
      chars = [*'0'..'9', *'A'..'Z', *'a'..'z']
      payload = Array.new(1_000_000) { chars.sample }.join
      deflated = deflate.compress(payload)
      expect(deflate.decompress(deflated)).to eq payload
    end
  end

  it 'can deflate an RFC 1950 compressed message' do
    deflated = Zlib::Deflate.deflate('hello world')
    deflate = JWE::Zip::Def.new
    expect(deflate.decompress(deflated)).to eq 'hello world'
  end

  context 'when limiting the decompressed size' do
    let(:deflate) { JWE::Zip::Def.new }
    let(:max) { JWE::Zip::Def::MAX_DECOMPRESSED_SIZE }

    it 'inflates content of exactly the maximum size' do
      payload = 'a' * max
      expect(deflate.decompress(deflate.compress(payload))).to eq payload
    end

    it 'rejects content exceeding the maximum size' do
      deflated = deflate.compress('a' * (max + 1))
      expect { deflate.decompress(deflated) }.to raise_error(JWE::InvalidData)
    end

    it 'rejects RFC 1950 content exceeding the maximum size' do
      deflated = Zlib::Deflate.deflate('a' * (max + 1))
      expect { deflate.decompress(deflated) }.to raise_error(JWE::InvalidData)
    end

    it 'feeds compressed data in bounded input chunks and aborts early on decompression bombs' do
      zlib = Zlib::Deflate.new(Zlib::BEST_COMPRESSION, -Zlib::MAX_WBITS)
      bomb = String.new(encoding: Encoding::BINARY)
      16.times { bomb << zlib.deflate("\x00".b * max) }
      bomb << zlib.finish

      chunk_sizes = []
      allow_any_instance_of(Zlib::Inflate).to receive(:inflate).and_wrap_original do |method, chunk, &block|
        chunk_sizes << chunk.bytesize
        method.call(chunk, &block)
      end

      expect { deflate.decompress(bomb) }.to raise_error(JWE::InvalidData)
      expect(chunk_sizes).to all(be <= JWE::Zip::Def::INPUT_CHUNK_SIZE)
      expect(chunk_sizes.sum).to be < bomb.bytesize
    end
  end
end
