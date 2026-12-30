require 'spec_helper'
require 'tmpdir'

RSpec.describe KeeperSecretsManager::Cache do
  include CacheTestLocation

  let(:temp_dir) { cache_test_directory }
  let(:cache_file) { use_cache_test_location(temp_dir) }

  before do
    # Override cache file location for tests
    allow(ENV).to receive(:[]).and_call_original
    cache_file
  end

  after do
    FileUtils.rm_rf(temp_dir)
  end

  def write_private_cache(data)
    # The Windows store accepts only a file with its own private descriptor.
    return described_class.save_cache(data) if CacheTestLocation.native_windows?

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

    it 'uses a private directory in the home directory when KSM_CACHE_DIR is not set', posix_cache: true do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(nil)
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq(File.join(Dir.home, '.ksm-ruby-cache', 'ksm_cache.bin'))
    end

    it 'uses the default directory when KSM_CACHE_DIR is empty', posix_cache: true do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return('')
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq(File.join(Dir.home, '.ksm-ruby-cache', 'ksm_cache.bin'))
    end

    it 'uses the default directory when KSM_CACHE_DIR is blank', posix_cache: true do
      allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return("  \t")
      allow(described_class).to receive(:cache_file_path).and_call_original

      expect(described_class.cache_file_path).to eq(File.join(Dir.home, '.ksm-ruby-cache', 'ksm_cache.bin'))
    end

    [nil, '', "  \t"].each do |value|
      it "uses AppData\\Local in the profile on Windows when KSM_CACHE_DIR is #{value.inspect}",
         windows_cache: true do
        allow(ENV).to receive(:[]).with('KSM_CACHE_DIR').and_return(value)
        allow(described_class).to receive(:cache_file_path).and_call_original
        profile = CacheTestLocation.native_api.profile_directory

        expect(described_class.cache_file_path).to eq("#{profile}\\AppData\\Local\\ksm-ruby-cache\\ksm_cache.bin")
        expect(described_class.cache_file_path).to eq(cache_file)
      end
    end
  end

  describe 'cache directory checks', posix_cache: true do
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

  describe 'error handling', posix_cache: true do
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

  describe 'cache file mode', posix_cache: true do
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

  describe 'cache file checks', posix_cache: true do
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
  let(:cache_app_key) { SecureRandom.random_bytes(32) }
  let(:sample_request_json) { '{"clientId":"test-client-id"}' }
  let(:network_error) { KeeperSecretsManager::NetworkError.new('Connection failed') }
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

  include CacheTestLocation

  let(:temp_dir) { cache_test_directory }
  let(:cache_file) { use_cache_test_location(temp_dir) }

  before do
    cache_file
    KeeperSecretsManager::Cache.clear_cache
  end

  after do
    FileUtils.rm_rf(temp_dir)
  end

  def post(request_url = url, request_key = transmission_key, app_key: cache_app_key, request_json: sample_request_json)
    described_class.call(request_url, request_key, encrypted_payload, true, app_key: app_key, request_json: request_json)
  end

  def ok_response(data)
    KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
  end

  def go_offline
    allow(described_class).to receive(:make_http_request).and_raise(network_error)
  end

  def expect_original_error
    expect { yield }.to raise_error(KeeperSecretsManager::NetworkError, 'Connection failed') do |error|
      expect(error).to equal(network_error)
    end
  end

  def cached_record_response(request_key, app_key = cache_app_key)
    crypto = KeeperSecretsManager::Crypto
    record_key = crypto.generate_encryption_key_bytes
    record_data = JSON.generate('title' => 'Test record', 'type' => 'login',
                                'fields' => [{ 'type' => 'password', 'value' => ['test password'] }])
    record = {
      'recordUid' => 'test-record-uid',
      'recordKey' => crypto.bytes_to_base64(crypto.encrypt_aes_gcm(record_key, app_key)),
      'data' => crypto.bytes_to_base64(crypto.encrypt_aes_gcm(record_data, record_key)),
      'revision' => 1
    }
    body = crypto.encrypt_aes_gcm(JSON.generate('records' => [record]), request_key.key)
    ok_response(body)
  end

  def bound_config
    config = KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'test.keepersecurity.com',
      'clientId' => 'test-client-id'
    )
    config.save_bytes(KeeperSecretsManager::ConfigKeys::KEY_APP_KEY, cache_app_key)
    config.save_bytes(KeeperSecretsManager::ConfigKeys::KEY_PRIVATE_KEY,
                      KeeperSecretsManager::Crypto.generate_ecc_keys.fetch(:private_key_bytes))
    config
  end

  describe '.call' do
    let(:live_response) { ok_response('response data') }

    before do
      allow(described_class).to receive(:make_http_request).and_return(live_response)
    end

    it 'saves a protected entry and returns the original response' do
      expect(post).to equal(live_response)

      cached = KeeperSecretsManager::Cache.get_cached_data
      expect(cached).not_to be_nil
      expect(cached).not_to include(transmission_key.key, live_response.data, cache_app_key)
    end

    it 'uses a new IV when it saves the same reply again' do
      now = Time.now
      allow(Time).to receive(:now).and_return(now)

      post
      first = KeeperSecretsManager::Cache.get_cached_data
      post
      expect(KeeperSecretsManager::Cache.get_cached_data).not_to eq(first)
    end

    it 'restores the response and its transmission key' do
      post
      stored_key = transmission_key.key
      transmission_key.key = SecureRandom.random_bytes(32)
      go_offline

      result = post
      expect(result.status_code).to eq(200)
      expect(result.data).to eq(live_response.data)
      expect(transmission_key.key).to eq(stored_key)
    end

    it 'raises the original error when no entry exists' do
      go_offline
      expect_original_error { post }
    end

    it 'rejects a damaged entry without changing the transmission key' do
      post
      entry = KeeperSecretsManager::Cache.get_cached_data
      index = entry.bytesize - 1
      entry.setbyte(index, entry.getbyte(index) ^ 1)
      KeeperSecretsManager::Cache.save_cache(entry)
      go_offline
      current_key = SecureRandom.random_bytes(32)
      transmission_key.key = current_key

      expect_original_error { post }
      expect(transmission_key.key).to equal(current_key)
    end

    it 'ignores a cache entry from an earlier version' do
      KeeperSecretsManager::Cache.save_cache('previous cache format' * 4)
      go_offline

      expect_original_error { post }
    end

    it 'ignores a truncated entry' do
      post
      entry = KeeperSecretsManager::Cache.get_cached_data
      KeeperSecretsManager::Cache.save_cache(entry.byteslice(0, 20))
      go_offline

      expect_original_error { post }
    end

    it 'rejects an entry from a different application' do
      post
      go_offline

      expect_original_error { post(app_key: SecureRandom.random_bytes(32)) }
    end

    it 'rejects an entry at its 24-hour expiry' do
      written_at = Time.at(1_800_000_000)
      allow(Time).to receive(:now).and_return(written_at)
      post
      go_offline

      allow(Time).to receive(:now).and_return(written_at + (24 * 60 * 60) - 1)
      expect(post.data).to eq(live_response.data)

      allow(Time).to receive(:now).and_return(written_at + (24 * 60 * 60))
      expect_original_error { post }
    end

    it 'rejects an entry dated in the future' do
      written_at = Time.at(1_800_000_000)
      allow(Time).to receive(:now).and_return(written_at)
      post
      go_offline

      allow(Time).to receive(:now).and_return(written_at - 1)
      expect_original_error { post }
    end

    [nil, 'invalid key'].each do |app_key|
      it "does not read or write an entry when the application key is #{app_key.nil? ? 'missing' : 'invalid'}" do
        expect(KeeperSecretsManager::Cache).not_to receive(:get_cached_data)
        expect(KeeperSecretsManager::Cache).not_to receive(:save_cache)

        expect(post(app_key: app_key)).to equal(live_response)
        go_offline
        expect_original_error { post(app_key: app_key) }
      end
    end

    it 'does not read or write an entry without request JSON' do
      expect(KeeperSecretsManager::Cache).not_to receive(:get_cached_data)
      expect(KeeperSecretsManager::Cache).not_to receive(:save_cache)

      expect(post(request_json: nil)).to equal(live_response)
      go_offline
      expect_original_error { post(request_json: nil) }
    end

    it 'returns the live response if cache protection fails' do
      allow(OpenSSL::KDF).to receive(:hkdf).and_raise(OpenSSL::KDF::KDFError)

      expect(post).to equal(live_response)
      expect(KeeperSecretsManager::Cache.cache_exists?).to be false
    end

    it 'raises the original error if reopening the cache fails' do
      post
      go_offline
      allow(OpenSSL::KDF).to receive(:hkdf).and_raise(OpenSSL::KDF::KDFError)

      expect_original_error { post }
    end

    it 'does not cache unsuccessful responses' do
      response = KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 500, data: 'error')
      allow(described_class).to receive(:make_http_request).and_return(response)

      expect(post).to equal(response)
      expect(KeeperSecretsManager::Cache.cache_exists?).to be false
    end

    it 'does not use the cache when a request error has an HTTP status' do
      post
      error = KeeperSecretsManager::NetworkError.new('HTTP error', status_code: 503)
      allow(described_class).to receive(:make_http_request).and_raise(error)

      expect(KeeperSecretsManager::Cache).not_to receive(:get_cached_data)
      expect { post }.to raise_error(KeeperSecretsManager::NetworkError) { |raised| expect(raised).to equal(error) }
    end

    [nil, ''].each do |data|
      it "does not cache a successful response with #{data.nil? ? 'no body' : 'an empty body'}" do
        response = ok_response(data)
        allow(described_class).to receive(:make_http_request).and_return(response)

        expect(post).to equal(response)
        expect(KeeperSecretsManager::Cache.cache_exists?).to be false
      end
    end
  end

  describe 'SDK integration' do
    it 'reads encrypted records offline with a new SDK instance' do
      allow(described_class).to receive(:make_http_request) do |_, request_key, *_|
        cached_record_response(request_key)
      end
      config = bound_config
      online = KeeperSecretsManager.new(config: config, custom_post_function: described_class)
      expect(online.get_secrets.map(&:title)).to eq(['Test record'])

      go_offline
      offline = KeeperSecretsManager.new(config: config, custom_post_function: described_class)
      records = offline.get_secrets
      expect(records.map(&:title)).to eq(['Test record'])
      expect(records.map(&:password)).to eq(['test password'])
    end

    it 'binds online without a cache entry and caches later reads' do
      crypto = KeeperSecretsManager::Crypto
      binding_key = crypto.generate_encryption_key_bytes
      encrypted_app_key = crypto.encrypt_aes_gcm(cache_app_key, binding_key)
      allow(described_class).to receive(:make_http_request) do |_, request_key, *_|
        data = JSON.generate('encryptedAppKey' => crypto.bytes_to_url_safe_str(encrypted_app_key))
        ok_response(crypto.encrypt_aes_gcm(data, request_key.key))
      end

      token = crypto.bytes_to_url_safe_str(binding_key)
      manager = KeeperSecretsManager.from_token(token, custom_post_function: described_class)
      expect(KeeperSecretsManager::Cache.cache_exists?).to be false

      allow(described_class).to receive(:make_http_request) do |_, request_key, *_|
        cached_record_response(request_key)
      end
      expect(manager.get_secrets.map(&:title)).to eq(['Test record'])
      expect(KeeperSecretsManager::Cache.cache_exists?).to be true
    end

    it 'keeps the four arguments to a custom post function' do
      custom_post = lambda do |_, request_key, _, _|
        cached_record_response(request_key)
      end
      manager = KeeperSecretsManager.new(config: bound_config, custom_post_function: custom_post)

      expect(manager.get_secrets.map(&:title)).to eq(['Test record'])
      expect(KeeperSecretsManager::Cache.cache_exists?).to be false
    end
  end

  describe 'cache slot' do
    let(:secret_url) { 'https://keepersecurity.com/api/rest/sm/v1/get_secret' }
    let(:folders_url) { 'https://keepersecurity.com/api/rest/sm/v1/get_folders' }

    it 'keeps the get_secret reply after an online get_folders call' do
      allow(described_class).to receive(:make_http_request).and_return(ok_response('secrets reply'))
      post(secret_url)

      allow(described_class).to receive(:make_http_request).and_return(ok_response('folders reply'))
      post(folders_url)

      go_offline
      result = post(secret_url)

      expect(result.data).to eq('secrets reply')
    end

    it 'does not serve the cached get_secret reply to an offline get_folders call' do
      allow(described_class).to receive(:make_http_request).and_return(ok_response('secrets reply'))
      post(secret_url)

      go_offline
      expect_original_error { post(folders_url) }
    end

    it 'sends get_folders requests to the network and does not cache them' do
      allow(described_class).to receive(:make_http_request).and_return(ok_response('folders reply'))

      result = post(folders_url)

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

    {
      'connection failure' => SocketError,
      'timeout' => Timeout::Error,
      'TLS error' => OpenSSL::SSL::SSLError
    }.each do |name, error_type|
      it "raises NetworkError on a #{name}" do
        http = instance_double(Net::HTTP)
        allow(Net::HTTP).to receive(:new).and_return(http)
        %i[use_ssl= verify_mode= cert_store=].each { |method| allow(http).to receive(method) }
        error = error_type.new('Request failed')
        allow(http).to receive(:request).and_raise(error)

        expect {
          described_class.make_http_request(url, transmission_key, encrypted_payload, true)
        }.to raise_error(KeeperSecretsManager::NetworkError, /HTTP request failed/) do |raised|
          expect(raised.cause).to equal(error)
        end
      end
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
