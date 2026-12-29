require 'spec_helper'
require 'tmpdir'

RSpec.describe KeeperSecretsManager::Cache do
  let(:temp_dir) { Dir.mktmpdir }
  let(:cache_file) { File.join(temp_dir, 'ksm_cache.bin') }

  before do
    # Override cache file location for tests
    allow(ENV).to receive(:[]).and_call_original
    allow(described_class).to receive(:cache_file_path).and_return(cache_file)
  end

  after do
    FileUtils.rm_rf(temp_dir)
  end

  def write_private_cache(data)
    File.open(cache_file, 'wb', 0o600) { |file| file.write(data) }
  end

  def directory_rule(directory)
    "Disk cache not used: #{directory} must be a directory with mode 0700 that the process user owns\n"
  end

  def file_rule(path)
    "Disk cache not used: #{path} must be a file with mode 0600 that the process user owns\n"
  end

  # Makes parent/cache in temp_dir and a link to parent. Returns the path of the cache directory through the link.
  def cache_directory_under_link(mode = 0o700)
    parent = File.join(temp_dir, 'parent')
    Dir.mkdir(parent, 0o700)
    Dir.mkdir(File.join(parent, 'cache'))
    File.chmod(mode, File.join(parent, 'cache'))
    File.symlink(parent, File.join(temp_dir, 'alias'))
    File.join(temp_dir, 'alias', 'cache')
  end

  describe '.save_cache' do
    it 'saves data to cache file' do
      data = 'test cache data'
      described_class.save_cache(data)

      expect(File.exist?(cache_file)).to be true
      expect(File.read(cache_file)).to eq(data)
    end

    it 'overwrites existing cache' do
      described_class.save_cache('first data')
      described_class.save_cache('second data')

      expect(File.read(cache_file)).to eq('second data')
    end

    it 'handles binary data' do
      binary_data = "\x00\x01\x02\xFF\xFE".force_encoding('ASCII-8BIT')
      described_class.save_cache(binary_data)

      loaded = File.binread(cache_file)
      expect(loaded).to eq(binary_data)
    end
  end

  describe '.get_cached_data' do
    it 'retrieves cached data' do
      data = 'cached content'
      write_private_cache(data)

      result = described_class.get_cached_data
      expect(result).to eq(data)
    end

    it 'returns nil when cache file does not exist' do
      result = described_class.get_cached_data
      expect(result).to be_nil
    end

    it 'handles binary data' do
      binary_data = "\x00\x01\x02\xFF\xFE".force_encoding('ASCII-8BIT')
      write_private_cache(binary_data)

      result = described_class.get_cached_data
      expect(result).to eq(binary_data)
    end
  end

  describe '.clear_cache' do
    it 'removes cache file' do
      described_class.save_cache('test')
      expect(File.exist?(cache_file)).to be true

      described_class.clear_cache
      expect(File.exist?(cache_file)).to be false
    end

    it 'does not raise error if cache does not exist' do
      expect { described_class.clear_cache }.not_to raise_error
    end
  end

  describe '.cache_exists?' do
    it 'returns true when cache file exists' do
      described_class.save_cache('test')
      expect(described_class.cache_exists?).to be true
    end

    it 'returns false when cache file does not exist' do
      expect(described_class.cache_exists?).to be false
    end
  end

  describe '.cache_file_path' do
    it 'uses KSM_CACHE_DIR environment variable when set' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return('/custom/path')
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq('/custom/path/ksm_cache.bin')
    end

    it 'uses a private directory in the home directory when KSM_CACHE_DIR is not set' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq(File.join(Dir.home, '.ksm-ruby-cache', 'ksm_cache.bin'))
    end

    it 'uses the default directory when KSM_CACHE_DIR is empty' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return('')
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq(File.join(Dir.home, '.ksm-ruby-cache', 'ksm_cache.bin'))
    end

    it 'uses the default directory when KSM_CACHE_DIR is blank' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return("  \t")
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq(File.join(Dir.home, '.ksm-ruby-cache', 'ksm_cache.bin'))
    end
  end

  describe 'cache directory checks' do
    before do
      allow(described_class).to receive(:cache_file_path).and_call_original
    end

    it 'creates the default directory on the first write' do
      allow(Dir).to receive(:home).and_return(temp_dir)
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
      directory = File.join(temp_dir, '.ksm-ruby-cache')

      expect(described_class.get_cached_data).to be_nil
      expect(Dir.exist?(directory)).to be false

      described_class.save_cache('data')

      expect(File.stat(directory).mode & 0o777).to eq(0o700)
      expect(described_class.get_cached_data).to eq('data')
    end

    it 'does not change the mode of an override directory' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)
      File.chmod(0o755, temp_dir)
      write_private_cache('old data')

      described_class.save_cache('new data')

      expect(described_class.get_cached_data).to be_nil
      expect(described_class.cache_exists?).to be false
      expect(File.stat(temp_dir).mode & 0o777).to eq(0o755)
      expect(File.binread(cache_file)).to eq('old data')
    end

    it 'does not create a missing override directory' do
      directory = File.join(temp_dir, 'missing')
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(directory)

      described_class.save_cache('data')

      expect(Dir.exist?(directory)).to be false
    end

    it 'does not use a linked override directory' do
      directory = File.join(temp_dir, 'target')
      link = File.join(temp_dir, 'link')
      Dir.mkdir(directory, 0o700)
      File.symlink(directory, link)
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(link)

      described_class.save_cache('data')

      expect(Dir.children(directory)).to be_empty
      expect(described_class.cache_exists?).to be false
    end

    it 'does not use a directory in a tree that fails the directory checks' do
      parent = File.join(temp_dir, 'parent')
      directory = File.join(parent, 'cache')
      Dir.mkdir(parent)
      File.chmod(0o777, parent)
      Dir.mkdir(directory, 0o700)
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(directory)

      described_class.save_cache('data')

      expect(Dir.children(directory)).to be_empty
    end

    it 'does not use the cache if the system cannot verify file access' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)
      allow(described_class).to receive(:cache_io_supported?).and_return(false)
      write_private_cache('old data')

      described_class.save_cache('new data')
      described_class.clear_cache

      expect(described_class.get_cached_data).to be_nil
      expect(described_class.cache_exists?).to be false
      expect(File.binread(cache_file)).to eq('old data')
    end

    it 'uses a cache directory under a linked parent directory' do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(cache_directory_under_link)

      described_class.save_cache('data')

      expect(File.binread(File.join(temp_dir, 'parent', 'cache', 'ksm_cache.bin'))).to eq('data')
      expect(described_class.get_cached_data).to eq('data')
    end

    it 'does not raise for a KSM_CACHE_DIR value that is not valid text' do
      directory = File.join(temp_dir, "bad\xFF")
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(directory)

      expect(described_class.cache_file_path).to eq(File.join(directory, 'ksm_cache.bin'))
      expect { described_class.save_cache('data') }.not_to raise_error
      expect(described_class.get_cached_data).to be_nil
      expect(described_class.cache_exists?).to be false
      expect { described_class.clear_cache }.not_to raise_error
    end

    context 'when KSM_DEBUG is set' do
      before { allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true') }

      it 'reports an override directory with a wider mode' do
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)
        File.chmod(0o755, temp_dir)

        expect { described_class.save_cache('data') }.to output(directory_rule(temp_dir)).to_stderr
        expect { expect(described_class.get_cached_data).to be_nil }.to output(directory_rule(temp_dir)).to_stderr
        expect(Dir.children(temp_dir)).to be_empty
      end

      it 'reports a default directory with a wider mode and does not change it' do
        allow(Dir).to receive(:home).and_return(temp_dir)
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
        directory = File.join(temp_dir, '.ksm-ruby-cache')
        Dir.mkdir(directory)
        File.chmod(0o755, directory)

        expect { described_class.save_cache('data') }.to output(directory_rule(directory)).to_stderr
        expect(File.stat(directory).mode & 0o777).to eq(0o755)
        expect(Dir.children(directory)).to be_empty
      end

      it 'reports a linked override directory' do
        directory = File.join(temp_dir, 'target')
        link = File.join(temp_dir, 'link')
        Dir.mkdir(directory, 0o700)
        File.symlink(directory, link)
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(link)

        expect { described_class.save_cache('data') }.to output(directory_rule(link)).to_stderr
      end

      it 'names the configured directory when a parent directory is a link' do
        directory = cache_directory_under_link(0o755)
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(directory)

        expect { described_class.save_cache('data') }.to output(directory_rule(directory)).to_stderr
      end

      it 'reports a directory that another account owns' do
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)
        resolved = File.join(File.realpath(File.dirname(temp_dir)), File.basename(temp_dir))
        allow(File).to receive(:lstat).and_call_original
        allow(File).to receive(:lstat).with(resolved).and_wrap_original do |lstat, path|
          lstat.call(path).tap { |stat| allow(stat).to receive(:owned?).and_return(false) }
        end

        expect { described_class.save_cache('data') }.to output(directory_rule(temp_dir)).to_stderr
        expect(Dir.children(temp_dir)).to be_empty
      end

      it 'reports the parent directory that another account can change' do
        parent = File.join(temp_dir, 'parent')
        directory = File.join(parent, 'cache')
        Dir.mkdir(parent)
        File.chmod(0o777, parent)
        Dir.mkdir(directory, 0o700)
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(directory)

        expect { described_class.save_cache('data') }
          .to output("Disk cache not used: another account can change #{File.realpath(parent)}\n").to_stderr
        expect(Dir.children(directory)).to be_empty
      end

      it 'reports the highest directory that another account can change' do
        parent = File.join(temp_dir, 'parent')
        child = File.join(parent, 'child')
        Dir.mkdir(parent)
        Dir.mkdir(child)
        File.chmod(0o777, parent)
        File.chmod(0o777, child)
        Dir.mkdir(File.join(child, 'cache'), 0o700)
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(File.join(child, 'cache'))

        expect { described_class.save_cache('data') }
          .to output("Disk cache not used: another account can change #{File.realpath(parent)}\n").to_stderr
      end

      it 'reports that the platform cannot check the cache file' do
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)
        allow(described_class).to receive(:cache_io_supported?).and_return(false)

        expect { described_class.save_cache('data') }
          .to output("Disk cache not used: this platform does not support the cache file checks\n").to_stderr
      end

      it 'does not report a directory that passes the checks' do
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)

        expect { described_class.save_cache('data') }.not_to output.to_stderr
        expect { expect(described_class.get_cached_data).to eq('data') }.not_to output.to_stderr
      end
    end

    it 'does not report a refused directory when KSM_DEBUG is not set' do
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return(nil)
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(temp_dir)
      File.chmod(0o755, temp_dir)

      expect { described_class.save_cache('data') }.not_to output.to_stderr
      expect { described_class.get_cached_data }.not_to output.to_stderr
    end
  end

  describe 'error handling' do
    context 'save_cache with write errors' do
      it 'silently handles permission denied errors' do
        allow(File).to receive(:open).and_raise(Errno::EACCES, 'Permission denied')

        expect { described_class.save_cache('test') }.not_to raise_error
      end

      it 'silently handles disk full errors' do
        allow(File).to receive(:open).and_raise(Errno::ENOSPC, 'No space left on device')

        expect { described_class.save_cache('test') }.not_to raise_error
      end

      it 'silently handles read-only filesystem errors' do
        allow(File).to receive(:open).and_raise(Errno::EROFS, 'Read-only file system')

        expect { described_class.save_cache('test') }.not_to raise_error
      end

      it 'warns with the path and the error type when KSM_DEBUG is enabled' do
        allow(File).to receive(:open).and_raise(IOError, 'Test error')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

        expect { described_class.save_cache('test') }
          .to output("Failed to write cache #{cache_file}: IOError\n").to_stderr
      end

      it 'warns without a path when the cache path is not available' do
        allow(described_class).to receive(:cache_file_path).and_raise(ArgumentError, 'non-absolute home')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

        expect { described_class.save_cache('test') }.to output("Failed to write cache: ArgumentError\n").to_stderr
      end

      it 'warns with the full path when the cache path is relative' do
        allow(described_class).to receive(:cache_file_path).and_return('ksm_cache.bin')
        allow(File).to receive(:open).and_raise(IOError, 'Test error')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

        Dir.chdir(temp_dir) do
          expect { described_class.save_cache('test') }
            .to output("Failed to write cache #{File.join(Dir.pwd, 'ksm_cache.bin')}: IOError\n").to_stderr
        end
      end

      [IOError, Errno::EPIPE].each do |error|
        it "does not raise when the warning fails with #{error}" do
          allow(File).to receive(:open).and_raise(IOError, 'Test error')
          allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')
          allow(described_class).to receive(:warn).and_raise(error)

          expect(described_class.save_cache('test')).to be_nil
        end
      end

      it 'does not warn when KSM_DEBUG is disabled' do
        allow(File).to receive(:open).and_raise(IOError, 'Test error')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return(nil)

        expect { described_class.save_cache('test') }.not_to output.to_stderr
      end
    end

    context 'get_cached_data with read errors' do
      it 'returns nil on permission denied' do
        write_private_cache('test')
        allow(File).to receive(:open).and_raise(Errno::EACCES, 'Permission denied')

        expect(described_class.get_cached_data).to be_nil
      end

      it 'returns nil on file corruption' do
        write_private_cache('test')
        allow(File).to receive(:open).and_raise(IOError, 'Corrupted file')

        expect(described_class.get_cached_data).to be_nil
      end

      it 'warns with the path and the error type when KSM_DEBUG is enabled' do
        write_private_cache('test')
        allow(File).to receive(:open).and_raise(IOError, 'Test error')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

        expect { described_class.get_cached_data }.to output("Failed to read cache #{cache_file}: IOError\n").to_stderr
      end

      it 'does not warn when KSM_DEBUG is disabled' do
        write_private_cache('test')
        allow(File).to receive(:open).and_raise(IOError, 'Test error')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return(nil)

        expect { described_class.get_cached_data }.not_to output.to_stderr
      end
    end

    context 'clear_cache with delete errors' do
      it 'silently handles permission denied errors' do
        described_class.save_cache('test')
        allow(File).to receive(:delete).and_raise(Errno::EACCES, 'Permission denied')

        expect { described_class.clear_cache }.not_to raise_error
      end

      it 'warns with the path and the error type when KSM_DEBUG is enabled' do
        described_class.save_cache('test')
        allow(File).to receive(:delete).and_raise(IOError, 'Test error')
        allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

        expect { described_class.clear_cache }.to output("Failed to delete cache #{cache_file}: IOError\n").to_stderr
      end
    end

    context 'when the cache path cannot be expanded' do
      before { allow(File).to receive(:expand_path).and_call_original }

      it 'does not raise from a cache call after an encoding error' do
        allow(File).to receive(:expand_path).with(cache_file).and_raise(Encoding::CompatibilityError)

        expect(described_class.save_cache('test')).to be_nil
        expect(described_class.get_cached_data).to be_nil
        expect(described_class.cache_exists?).to be false
        expect(described_class.clear_cache).to be_nil
      end

      [Encoding::CompatibilityError, Errno::ENOENT].each do |error|
        it "warns without a path after #{error} when KSM_DEBUG is enabled" do
          allow(File).to receive(:expand_path).with(cache_file).and_raise(error)
          allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

          expect { described_class.save_cache('test') }.to output("Failed to write cache: #{error}\n").to_stderr
        end
      end
    end
  end

  describe 'large data handling' do
    it 'handles very large cache files' do
      large_data = 'x' * (10 * 1024 * 1024) # 10 MB
      described_class.save_cache(large_data)

      result = described_class.get_cached_data
      expect(result).to eq(large_data)
      expect(result.bytesize).to eq(10 * 1024 * 1024)
    end

    it 'handles empty cache data' do
      described_class.save_cache('')

      result = described_class.get_cached_data
      expect(result).to eq('')
    end
  end

  describe 'cache file mode' do
    before { skip 'POSIX file modes only' if Gem.win_platform? }

    def file_mode(path)
      File.stat(path).mode & 0o777
    end

    def with_umask(mask)
      old_mask = File.umask(mask)
      yield
    ensure
      File.umask(old_mask)
    end

    it 'creates the cache file with owner-only mode' do
      with_umask(0o022) { described_class.save_cache('data') }

      expect(file_mode(cache_file)).to eq(0o600)
    end

    it 'creates the cache file with owner-only mode when the umask is 000' do
      with_umask(0) { described_class.save_cache('data') }

      expect(file_mode(cache_file)).to eq(0o600)
    end

    it 'creates the cache file owner-only before the explicit chmod runs' do
      allow_any_instance_of(File).to receive(:chmod).and_return(0)

      with_umask(0o022) { described_class.save_cache('data') }

      expect(file_mode(cache_file)).to eq(0o600)
    end

    it 'narrows a wider existing cache file on rewrite' do
      File.binwrite(cache_file, 'old data')
      File.chmod(0o666, cache_file)

      described_class.save_cache('new data')

      expect(file_mode(cache_file)).to eq(0o600)
      expect(File.binread(cache_file)).to eq('new data')
    end

    it 'does not read a cache file with a wider mode' do
      File.binwrite(cache_file, 'data')
      File.chmod(0o644, cache_file)

      expect(described_class.get_cached_data).to be_nil
      expect(described_class.cache_exists?).to be false
    end

    it 'reports a cache file with a wider mode when KSM_DEBUG is set' do
      File.binwrite(cache_file, 'data')
      File.chmod(0o644, cache_file)
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('1')

      expect { expect(described_class.get_cached_data).to be_nil }.to output(file_rule(cache_file)).to_stderr
    end
  end

  describe 'cache file checks' do
    it 'replaces a link at the cache path without a change to its target' do
      other_file = File.join(temp_dir, 'other')
      File.binwrite(other_file, 'other data')
      File.symlink(other_file, cache_file)

      described_class.save_cache('cache data')

      expect(File.symlink?(cache_file)).to be false
      expect(File.binread(cache_file)).to eq('cache data')
      expect(File.binread(other_file)).to eq('other data')
    end

    it 'does not read a linked cache file' do
      other_file = File.join(temp_dir, 'other')
      File.open(other_file, 'wb', 0o600) { |file| file.write('other data') }
      File.symlink(other_file, cache_file)

      expect(described_class.get_cached_data).to be_nil
      expect(described_class.cache_exists?).to be false
    end

    it 'reports a linked cache file when KSM_DEBUG is set' do
      other_file = File.join(temp_dir, 'other')
      File.open(other_file, 'wb', 0o600) { |file| file.write('other data') }
      File.symlink(other_file, cache_file)
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

      expect { expect(described_class.get_cached_data).to be_nil }.to output(file_rule(cache_file)).to_stderr
    end

    it 'names the configured file when a parent directory is a link' do
      linked_file = File.join(cache_directory_under_link, 'ksm_cache.bin')
      File.binwrite(linked_file, 'data')
      File.chmod(0o644, linked_file)
      allow(described_class).to receive(:cache_file_path).and_return(linked_file)
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

      expect { expect(described_class.get_cached_data).to be_nil }.to output(file_rule(linked_file)).to_stderr
    end

    it 'does not report a missing cache file when KSM_DEBUG is set' do
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')

      expect { expect(described_class.get_cached_data).to be_nil }.not_to output.to_stderr
      expect { expect(described_class.cache_exists?).to be false }.not_to output.to_stderr
      expect { described_class.clear_cache }.not_to output.to_stderr
    end

    it 'checks the file owner after it opens the file' do
      write_private_cache('data')
      allow(File).to receive(:open).and_wrap_original do |open, *args, &block|
        open.call(*args) do |file|
          stat = file.stat
          allow(stat).to receive(:owned?).and_return(false)
          allow(file).to receive(:stat).and_return(stat)
          expect(file).not_to receive(:read)
          block.call(file)
        end
      end

      expect(described_class.get_cached_data).to be_nil
    end

    it 'reports a cache file that fails the check after it opens the file when KSM_DEBUG is set' do
      write_private_cache('data')
      allow(ENV).to receive(:[]).with('KSM_DEBUG').and_return('true')
      allow(File).to receive(:open).and_wrap_original do |open, *args, &block|
        open.call(*args) do |file|
          stat = file.stat
          allow(stat).to receive(:owned?).and_return(false)
          allow(file).to receive(:stat).and_return(stat)
          block.call(file)
        end
      end

      expect { expect(described_class.get_cached_data).to be_nil }.to output(file_rule(cache_file)).to_stderr
    end

    it 'does not read a directory at the cache file path' do
      Dir.mkdir(cache_file, 0o700)

      expect(described_class.get_cached_data).to be_nil
      expect(described_class.cache_exists?).to be false
    end

    it 'keeps the current cache file and removes the temporary file if replacement fails' do
      write_private_cache('old data')
      allow(File).to receive(:rename).and_raise(Errno::EACCES)

      described_class.save_cache('new data')

      expect(File.binread(cache_file)).to eq('old data')
      expect(Dir.children(temp_dir)).to eq(['ksm_cache.bin'])
    end
  end
end

RSpec.describe KeeperSecretsManager::CachingPostFunction do
  let(:url) { 'https://keepersecurity.com/api/rest/sm/v1/get_secret' }
  let(:transmission_key) do
    KeeperSecretsManager::Dto::TransmissionKey.new(
      public_key_id: '10',
      key: SecureRandom.random_bytes(32),
      encrypted_key: SecureRandom.random_bytes(100)
    )
  end
  let(:encrypted_payload) do
    payload = double('EncryptedPayload')
    allow(payload).to receive(:encrypted_payload).and_return('encrypted data')
    allow(payload).to receive(:signature).and_return(SecureRandom.random_bytes(64))
    payload
  end

  let(:temp_dir) { Dir.mktmpdir }
  let(:cache_file) { File.join(temp_dir, 'ksm_cache.bin') }

  before do
    allow(KeeperSecretsManager::Cache).to receive(:cache_file_path).and_return(cache_file)
    KeeperSecretsManager::Cache.clear_cache
  end

  after do
    FileUtils.rm_rf(temp_dir)
  end

  describe '.call' do
    context 'on successful network request' do
      it 'saves response to cache' do
        # Mock successful HTTP response
        response = KeeperSecretsManager::Dto::KSMHttpResponse.new(
          status_code: 200,
          data: 'response data'
        )

        allow(described_class).to receive(:make_http_request).and_return(response)

        result = described_class.call(url, transmission_key, encrypted_payload, true)

        expect(result).to eq(response)
        expect(KeeperSecretsManager::Cache.cache_exists?).to be true

        # Verify cache contains transmission key + response data
        cached = KeeperSecretsManager::Cache.get_cached_data
        expect(cached[0...32]).to eq(transmission_key.key)
        expect(cached[32..-1]).to eq('response data')
      end
    end

    context 'on network failure with cache available' do
      it 'falls back to cached data' do
        # Prime cache first
        cache_data = transmission_key.key + 'cached response data'
        KeeperSecretsManager::Cache.save_cache(cache_data)

        # Simulate network failure
        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError, 'Connection failed'
        )

        result = described_class.call(url, transmission_key, encrypted_payload, true)

        expect(result).to be_a(KeeperSecretsManager::Dto::KSMHttpResponse)
        expect(result.status_code).to eq(200)
        expect(result.data).to eq('cached response data')
      end

      it 'updates transmission key with cached version' do
        original_key = transmission_key.key.dup
        cached_key = SecureRandom.random_bytes(32)
        cache_data = cached_key + 'response'
        KeeperSecretsManager::Cache.save_cache(cache_data)

        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError
        )

        described_class.call(url, transmission_key, encrypted_payload, true)

        expect(transmission_key.key).to eq(cached_key)
        expect(transmission_key.key).not_to eq(original_key)
      end
    end

    context 'on network failure without cache' do
      it 're-raises the network error' do
        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError, 'No connection'
        )

        expect {
          described_class.call(url, transmission_key, encrypted_payload, true)
        }.to raise_error(KeeperSecretsManager::NetworkError, 'No connection')
      end
    end

    context 'with invalid cache data' do
      it 're-raises error if cache is too small' do
        # Cache with less than 32 bytes (invalid)
        KeeperSecretsManager::Cache.save_cache('too short')

        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError.new('Network error')
        )

        expect {
          described_class.call(url, transmission_key, encrypted_payload, true)
        }.to raise_error(KeeperSecretsManager::NetworkError, 'Network error')
      end

      it 're-raises error if cache is exactly 32 bytes (no response data)' do
        # Cache with exactly 32 bytes (transmission key only, no response)
        KeeperSecretsManager::Cache.save_cache(SecureRandom.random_bytes(32))

        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError.new('Network error')
        )

        expect {
          described_class.call(url, transmission_key, encrypted_payload, true)
        }.to raise_error(KeeperSecretsManager::NetworkError, 'Network error')
      end

      it 're-raises error if cache is empty' do
        KeeperSecretsManager::Cache.save_cache('')

        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError.new('Network error')
        )

        expect {
          described_class.call(url, transmission_key, encrypted_payload, true)
        }.to raise_error(KeeperSecretsManager::NetworkError, 'Network error')
      end
    end

    context 'response variations' do
      it 'does not cache unsuccessful responses' do
        response = KeeperSecretsManager::Dto::KSMHttpResponse.new(
          status_code: 500,
          data: 'error response'
        )

        allow(described_class).to receive(:make_http_request).and_return(response)

        described_class.call(url, transmission_key, encrypted_payload, true)

        expect(KeeperSecretsManager::Cache.cache_exists?).to be false
      end

      it 'does not cache responses without data' do
        response = KeeperSecretsManager::Dto::KSMHttpResponse.new(
          status_code: 200,
          data: nil
        )

        allow(described_class).to receive(:make_http_request).and_return(response)

        described_class.call(url, transmission_key, encrypted_payload, true)

        expect(KeeperSecretsManager::Cache.cache_exists?).to be false
      end

      it 'caches responses with empty data' do
        response = KeeperSecretsManager::Dto::KSMHttpResponse.new(
          status_code: 200,
          data: ''
        )

        allow(described_class).to receive(:make_http_request).and_return(response)

        described_class.call(url, transmission_key, encrypted_payload, true)

        # Empty string is truthy in Ruby, so it will be cached
        expect(KeeperSecretsManager::Cache.cache_exists?).to be true
      end
    end

    context 'cache with minimal valid data' do
      it 'uses cache with exactly 33 bytes (32 key + 1 byte response)' do
        cache_data = SecureRandom.random_bytes(32) + 'x'
        KeeperSecretsManager::Cache.save_cache(cache_data)

        allow(described_class).to receive(:make_http_request).and_raise(
          KeeperSecretsManager::NetworkError
        )

        result = described_class.call(url, transmission_key, encrypted_payload, true)

        expect(result.status_code).to eq(200)
        expect(result.data).to eq('x')
      end
    end
  end

  describe 'cache slot' do
    let(:secret_url) { 'https://keepersecurity.com/api/rest/sm/v1/get_secret' }
    let(:folders_url) { 'https://keepersecurity.com/api/rest/sm/v1/get_folders' }

    def ok_response(data)
      KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
    end

    it 'keeps the get_secret reply after an online get_folders call' do
      allow(described_class).to receive(:make_http_request).and_return(ok_response('secrets reply'))
      described_class.call(secret_url, transmission_key, encrypted_payload, true)

      allow(described_class).to receive(:make_http_request).and_return(ok_response('folders reply'))
      described_class.call(folders_url, transmission_key, encrypted_payload, true)

      allow(described_class).to receive(:make_http_request).and_raise(
        KeeperSecretsManager::NetworkError, 'offline'
      )
      result = described_class.call(secret_url, transmission_key, encrypted_payload, true)

      expect(result.data).to eq('secrets reply')
    end

    it 'does not serve the cached get_secret reply to an offline get_folders call' do
      allow(described_class).to receive(:make_http_request).and_return(ok_response('secrets reply'))
      described_class.call(secret_url, transmission_key, encrypted_payload, true)

      allow(described_class).to receive(:make_http_request).and_raise(
        KeeperSecretsManager::NetworkError, 'offline'
      )

      expect {
        described_class.call(folders_url, transmission_key, encrypted_payload, true)
      }.to raise_error(KeeperSecretsManager::NetworkError, 'offline')
    end

    it 'sends get_folders requests to the network and does not cache them' do
      allow(described_class).to receive(:make_http_request).and_return(ok_response('folders reply'))

      result = described_class.call(folders_url, transmission_key, encrypted_payload, true)

      expect(result.data).to eq('folders reply')
      expect(KeeperSecretsManager::Cache.cache_exists?).to be false
    end
  end

  describe '.make_http_request' do
    let(:url) { 'https://keepersecurity.com/api/test' }
    let(:transmission_key) do
      KeeperSecretsManager::Dto::TransmissionKey.new(
        public_key_id: '10',
        key: SecureRandom.random_bytes(32),
        encrypted_key: SecureRandom.random_bytes(100)
      )
    end
    let(:encrypted_payload) do
      payload = double('EncryptedPayload')
      allow(payload).to receive(:encrypted_payload).and_return('test payload')
      allow(payload).to receive(:signature).and_return(SecureRandom.random_bytes(64))
      payload
    end

    it 'raises NetworkError on connection failure' do
      allow(Net::HTTP).to receive(:new).and_raise(SocketError, 'getaddrinfo: Name or service not known')

      expect {
        described_class.make_http_request(url, transmission_key, encrypted_payload, true)
      }.to raise_error(KeeperSecretsManager::NetworkError, /HTTP request failed/)
    end

    it 'raises NetworkError on timeout' do
      allow(Net::HTTP).to receive(:new).and_raise(Timeout::Error, 'execution expired')

      expect {
        described_class.make_http_request(url, transmission_key, encrypted_payload, true)
      }.to raise_error(KeeperSecretsManager::NetworkError, /HTTP request failed/)
    end

    it 'raises NetworkError on SSL errors' do
      allow(Net::HTTP).to receive(:new).and_raise(OpenSSL::SSL::SSLError, 'certificate verify failed')

      expect {
        described_class.make_http_request(url, transmission_key, encrypted_payload, true)
      }.to raise_error(KeeperSecretsManager::NetworkError, /HTTP request failed/)
    end

    it 'configures SSL verification when verify_ssl_certs is true' do
      http = instance_double(Net::HTTP)
      store = instance_double(OpenSSL::X509::Store)

      allow(Net::HTTP).to receive(:new).and_return(http)
      allow(http).to receive(:use_ssl=)
      allow(http).to receive(:verify_mode=)
      allow(http).to receive(:cert_store=)
      allow(OpenSSL::X509::Store).to receive(:new).and_return(store)
      allow(store).to receive(:set_default_paths)
      allow(http).to receive(:request).and_return(
        double('Response', code: '200', body: 'response')
      )

      described_class.make_http_request(url, transmission_key, encrypted_payload, true)

      expect(http).to have_received(:verify_mode=).with(OpenSSL::SSL::VERIFY_PEER)
      expect(http).to have_received(:cert_store=).with(store)
    end

    it 'disables SSL verification when verify_ssl_certs is false' do
      http = instance_double(Net::HTTP)

      allow(Net::HTTP).to receive(:new).and_return(http)
      allow(http).to receive(:use_ssl=)
      allow(http).to receive(:verify_mode=)
      allow(http).to receive(:request).and_return(
        double('Response', code: '200', body: 'response')
      )

      described_class.make_http_request(url, transmission_key, encrypted_payload, false)

      expect(http).to have_received(:verify_mode=).with(OpenSSL::SSL::VERIFY_NONE)
      expect(http).not_to receive(:cert_store=)
    end
  end
end
