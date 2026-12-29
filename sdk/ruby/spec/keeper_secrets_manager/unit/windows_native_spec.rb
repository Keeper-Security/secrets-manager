# frozen_string_literal: true

require 'spec_helper'

# These examples run on every platform. They do not load Fiddle.
RSpec.describe KeeperSecretsManager::Cache::WindowsNative do
  describe '.wide and .from_wide' do
    it 'ends the UTF-16LE text with one NUL character' do
      expect(described_class.wide('C:\\a').bytes).to eq([0x43, 0, 0x3A, 0, 0x5C, 0, 0x61, 0, 0, 0])
      expect(described_class.wide('C:\\a').encoding).to eq(Encoding::UTF_16LE)
    end

    it 'converts text outside ASCII in both directions' do
      text = "C:\\Users\\J\u00FCrgen\\\u{1F600}"

      expect(described_class.from_wide(described_class.wide(text).b)).to eq(text)
    end

    it 'returns UTF-8 text' do
      expect(described_class.from_wide(described_class.wide('x').b).encoding).to eq(Encoding::UTF_8)
    end

    it 'stops at the first NUL character' do
      expect(described_class.from_wide("ab\0cd".encode(Encoding::UTF_16LE).b)).to eq('ab')
    end

    it 'reads a buffer without a NUL character and an empty buffer' do
      expect(described_class.from_wide('ab'.encode(Encoding::UTF_16LE).b)).to eq('ab')
      expect(described_class.from_wide(''.b)).to eq('')
    end

    it 'raises for an unpaired surrogate' do
      expect { described_class.from_wide([0xD800, 0x41].pack('v*')) }.to raise_error(EncodingError)
    end
  end

  describe '.long_path and .strip_long_path' do
    it 'adds the long path prefix once' do
      expect(described_class.long_path('C:\\Users\\a')).to eq('\\\\?\\C:\\Users\\a')
      expect(described_class.long_path('\\\\?\\C:\\Users\\a')).to eq('\\\\?\\C:\\Users\\a')
    end

    it 'removes the long path prefix' do
      expect(described_class.strip_long_path('\\\\?\\C:\\Users\\a')).to eq('C:\\Users\\a')
    end

    it 'keeps the network form of a UNC path' do
      expect(described_class.strip_long_path('\\\\?\\UNC\\server\\share\\a')).to eq('\\\\server\\share\\a')
    end

    it 'keeps a path without the prefix' do
      expect(described_class.strip_long_path('C:\\a')).to eq('C:\\a')
    end
  end

  describe '.security_attributes' do
    it 'packs the x64 SECURITY_ATTRIBUTES layout' do
      bytes = described_class.security_attributes(0x1122_3344_5566_7788)

      expect(bytes.bytesize).to eq(24)
      expect(bytes.unpack('VVQ<VV')).to eq([24, 0, 0x1122_3344_5566_7788, 0, 0])
    end
  end

  describe '.rename_information' do
    let(:target) { '\\\\?\\C:\\Users\\alice\\AppData\\Local\\ksm-ruby-cache\\ksm_cache.bin' }
    let(:name) { target.encode(Encoding::UTF_16LE).b }

    it 'packs the x64 FILE_RENAME_INFO layout with the flags, no root folder and the full path' do
      bytes = described_class.rename_information(target, 3)

      expect(bytes.byteslice(0, 20).unpack('VVQ<V')).to eq([3, 0, 0, name.bytesize])
      expect(bytes.byteslice(20, name.bytesize)).to eq(name)
      expect(bytes.byteslice(20 + name.bytesize, 2)).to eq("\0\0".b)
      expect(bytes.bytesize).to eq(22 + name.bytesize)
    end

    it 'keeps the size of the structure for a short name' do
      bytes = described_class.rename_information('a', 1)

      expect(bytes.bytesize).to eq(24)
      expect(bytes.byteslice(16, 4).unpack1('V')).to eq(2)
    end

    it 'sets the ReplaceIfExists byte of the legacy structure' do
      expect(described_class.rename_information(target, 1).getbyte(0)).to eq(1)
    end

    it 'returns binary data' do
      expect(described_class.rename_information(target, 3).encoding).to eq(Encoding::BINARY)
    end
  end

  describe '.file_information' do
    it 'reads the BY_HANDLE_FILE_INFORMATION layout' do
      # Attributes, three FILETIME values, volume serial, size high and low, links, index high and low.
      bytes = [0x20, 1, 2, 3, 0xA1B2_C3D4, 0, 5, 2, 0x0001_0002, 0x0003_0004].pack('VQ<Q<Q<V6')

      expect(bytes.bytesize).to eq(52)
      expect(described_class.file_information(bytes))
        .to eq(volume: 0xA1B2_C3D4, index: 0x0001_0002_0003_0004, links: 2)
    end
  end

  describe '.load' do
    before do
      described_class.send(:reset_for_tests)
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return(nil)
    end

    after { described_class.send(:reset_for_tests) }

    %w[x86_64-linux arm64-darwin24 x86_64-cygwin i386-mingw32 aarch64-mingw-ucrt java].each do |platform|
      it "returns nil and does not load Fiddle on #{platform}" do
        stub_const('RUBY_PLATFORM', platform)
        expect(described_class).not_to receive(:require)

        expect(described_class.load).to be_nil
      end
    end

    it 'returns nil on another Ruby engine' do
      stub_const('RUBY_PLATFORM', 'x64-mingw-ucrt')
      stub_const('RUBY_ENGINE', 'jruby')
      expect(described_class).not_to receive(:require)

      expect(described_class.load).to be_nil
    end

    it 'returns a kept result without the lock' do
      backend = Object.new
      allow(described_class).to receive(:build).and_return(backend)
      described_class.load
      allow(described_class::LOAD_LOCK).to receive(:synchronize).and_call_original

      expect(described_class.load).to equal(backend)
      expect(described_class::LOAD_LOCK).not_to have_received(:synchronize)
    end

    # Mutex#synchronize raises this ThreadError in a signal handler.
    it 'returns nil and keeps no result when it cannot take the lock' do
      backend = Object.new
      allow(described_class).to receive(:build).and_return(backend)
      refused = false
      allow(described_class::LOAD_LOCK).to receive(:synchronize).and_wrap_original do |original, &block|
        next original.call(&block) if refused

        refused = true
        raise ThreadError, "can't be called from trap context"
      end

      expect(described_class.load).to be_nil
      expect(described_class.instance_variable_defined?(:@instance)).to be false
      expect(described_class.load).to equal(backend)
      expect(described_class).to have_received(:build).once
    end

    context 'with 64-bit native Windows' do
      before { stub_const('RUBY_PLATFORM', 'x64-mingw-ucrt') }

      it 'returns nil without a warning when Fiddle does not load' do
        allow(described_class).to receive(:require).with('fiddle').and_raise(LoadError)

        expect { expect(described_class.load).to be_nil }.not_to output.to_stderr
      end

      it 'prints only the error class with KSM_DEBUG' do
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')
        allow(described_class).to receive(:require).with('fiddle').and_raise(LoadError)

        expect { described_class.load }.to output("Failed to load the Windows cache backend (LoadError)\n").to_stderr
      end

      it 'does not read the error message' do
        error = Class.new(LoadError) do # rubocop:disable Lint/InheritException
          def message
            raise 'message read'
          end

          def to_s
            raise 'message read'
          end

          def full_message(*)
            raise 'message read'
          end
        end
        stub_const('KsmSpecLoadError', error)
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')
        allow(described_class).to receive(:require).with('fiddle').and_raise(KsmSpecLoadError)

        expect { expect(described_class.load).to be_nil }
          .to output("Failed to load the Windows cache backend (KsmSpecLoadError)\n").to_stderr
      end

      it 'returns nil when a Windows function does not bind' do
        allow(described_class).to receive(:require).with('fiddle').and_return(true)
        allow(described_class).to receive(:new).and_raise(NotImplementedError)

        expect(described_class.load).to be_nil
      end

      it 'keeps the result for the process' do
        allow(described_class).to receive(:require).with('fiddle').and_raise(LoadError)

        2.times { described_class.load }

        expect(described_class).to have_received(:require).once
      end

      # The rescue clause of load must not see a ThreadError. The default Timeout raises an exception that is
      # not a StandardError.
      [StandardError, ThreadError, Exception].each do |base|
        it "keeps the backend and then raises an exception (#{base}) that arrives during the build" do
          stop = Class.new(base)
          backend = Object.new
          building = Queue.new
          finish = Queue.new
          allow(described_class).to receive(:require).with('fiddle').and_return(true)
          allow(described_class).to receive(:new) do
            building << true
            finish.pop
            backend
          end
          loader = Thread.new do
            described_class.load
          rescue stop
            :raised
          end
          building.pop
          loader.raise(stop)
          finish << true

          expect(loader.value).to eq(:raised)
          expect(described_class.load).to equal(backend)
          expect(described_class).to have_received(:new).once
        end
      end
    end
  end

  # A signal handler cannot lock a Mutex. Windows has no USR1 signal, so these examples do not exist there.
  if Signal.list.key?('USR1')
    # Runs the block in a USR1 handler and returns [:returned, value] or [:raised, error]. The block must
    # not call a let method or a method that RSpec stubs, because each of them locks a Mutex.
    def in_signal_handler(&block)
      outcome = nil
      previous = Signal.trap('USR1') { outcome = signal_outcome(&block) }
      Process.kill('USR1', Process.pid)
      50.times { outcome ? break : sleep(0.1) }
      outcome
    ensure
      Signal.trap('USR1', previous) if previous
    end

    def signal_outcome
      [:returned, yield]
    rescue Exception => e # rubocop:disable Lint/RescueException
      [:raised, e]
    end

    def save_and_read_in_signal_handler
      cache = KeeperSecretsManager::Cache
      in_signal_handler { [cache.save_cache('data'), cache.get_cached_data] }
    end

    # Runs the block with memo as the kept backend (no argument: no kept backend), then restores the
    # previous kept backend.
    def with_backend_memo(*memo, &block)
      native = described_class
      saved = native.instance_variable_defined?(:@instance) ? [native.instance_variable_get(:@instance)] : []
      native.send(:reset_for_tests)
      native.instance_variable_set(:@instance, *memo) unless memo.empty?
      without_cache_directory(&block)
    ensure
      native.send(:reset_for_tests)
      native.instance_variable_set(:@instance, *saved) unless saved.empty?
    end

    # Runs the block without KSM_CACHE_DIR, then restores it.
    def without_cache_directory
      saved = ENV.delete('KSM_CACHE_DIR')
      yield
    ensure
      ENV['KSM_CACHE_DIR'] = saved if saved
    end

    describe 'cache calls in a signal handler' do
      before do
        # Cache takes its native Windows branch.
        stub_const('File::ALT_SEPARATOR', '\\')
        stub_const('RUBY_PLATFORM', 'x64-mingw-ucrt')
      end

      it 'saves and reads the entry with a kept backend' do
        fake = FakeWindowsApi.new

        expect(with_backend_memo(fake) { save_and_read_in_signal_handler }).to eq([:returned, [4, 'data']])
        expect(fake.open_handle_count).to eq(0)
      end

      it 'returns nil without an error and keeps no backend when no backend is kept' do
        kept = true
        outcome = with_backend_memo do
          save_and_read_in_signal_handler.tap { kept = described_class.instance_variable_defined?(:@instance) }
        end

        expect(outcome).to eq([:returned, [nil, nil]])
        expect(kept).to be false
      end
    end
  end

  describe 'RELEASE_GVL' do
    it 'lists only FlushFileBuffers' do
      expect(described_class::RELEASE_GVL).to eq(%i[FlushFileBuffers])
      expect(described_class::RELEASE_GVL).to be_frozen
      expect(described_class::FUNCTIONS).to include(*described_class::RELEASE_GVL)
    end

    it 'binds the listed functions without the GVL and every other function with the GVL' do
      gvl = {}
      stub_const('Fiddle::Function', Class.new do
        define_method(:initialize) { |name, *_types, need_gvl:| gvl[name] = need_gvl }
      end)
      names = Hash.new { |_names, name| name.to_sym }
      types = described_class::FUNCTIONS.values.flat_map { |(_, arguments, result)| arguments + [result] }
      api = described_class.allocate
      api.instance_variable_set(:@libraries, described_class::LIBRARIES.keys.to_h { |key| [key, names] })
      api.instance_variable_set(:@types, types.to_h { |type| [type, 0] })
      api.instance_variable_set(:@functions, {})
      described_class::FUNCTIONS.each { |name, spec| api.send(:bind, name, *spec) }

      expect(gvl.size).to eq(described_class::FUNCTIONS.size)
      expect(gvl.reject { |_name, need_gvl| need_gvl }.keys).to eq(%i[FlushFileBuffers])
    end
  end

  describe 'OPEN_MODES' do
    # The rights that the share check of CreateFileW counts. GENERIC_READ includes FILE_READ_DATA (0x1),
    # GENERIC_EXECUTE (0x20000000) includes FILE_EXECUTE, and GENERIC_WRITE includes FILE_WRITE_DATA (0x2)
    # and FILE_APPEND_DATA (0x4). FILE_EXECUTE has the same value as FILE_TRAVERSE.
    def checked_access(mask)
      rights = {
        read: described_class::GENERIC_READ | 0x2000_0000 | described_class::FILE_TRAVERSE | 0x1,
        write: described_class::GENERIC_WRITE | 0x4 | 0x2,
        delete: described_class::DELETE
      }
      rights.select { |_name, bits| (mask & bits).nonzero? }.keys
    end

    def share_flags(mask)
      flags = { read: described_class::FILE_SHARE_READ, write: described_class::FILE_SHARE_WRITE,
                delete: described_class::FILE_SHARE_DELETE }
      flags.select { |_name, bit| (mask & bit).nonzero? }.keys
    end

    it 'gives the same access and share flags as the fake API' do
      described_class::OPEN_MODES.each do |purpose, (access, share)|
        expect(access: checked_access(access), share: share_flags(share))
          .to eq(FakeWindowsApi::MODES.fetch(purpose)), purpose.to_s
      end
    end
  end
end
