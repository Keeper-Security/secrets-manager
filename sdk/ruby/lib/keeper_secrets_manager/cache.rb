require 'tempfile'
require 'uri'

module KeeperSecretsManager
  # File-based caching for disaster recovery
  # Stores encrypted API responses to allow offline access when network is unavailable
  class Cache
    def self.cache_file_path
      File.join(cache_directory_override || default_cache_directory, 'ksm_cache.bin')
    end

    def self.save_cache(data)
      path = safe_cache_path(create_directory: true)
      return unless path

      Tempfile.create('ksm-cache-', File.dirname(path), binmode: true) do |file|
        file.chmod(0o600)
        written = file.write(data)
        file.flush
        file.fsync
        file.close
        File.rename(file.path, path)
        written
      end
    rescue SystemCallError, IOError, ArgumentError, EncodingError => e
      warn_cache_error('write', e)
    end

    def self.get_cached_data
      with_cache_file(&:read)
    rescue Errno::ENOENT
      nil
    rescue SystemCallError, IOError, ArgumentError, EncodingError => e
      warn_cache_error('read', e)
      nil
    end

    def self.clear_cache
      path = safe_cache_path
      File.delete(path) if path
    rescue Errno::ENOENT
      nil
    rescue SystemCallError, IOError, ArgumentError, EncodingError => e
      warn_cache_error('delete', e)
    end

    def self.cache_exists?
      with_cache_file { true } == true
    rescue SystemCallError, IOError, ArgumentError, EncodingError
      false
    end

    def self.cache_directory_override
      directory = ENV['KSM_CACHE_DIR']
      # The value can hold bytes that are not valid text, so check it as bytes.
      directory unless directory.nil? || directory.b.strip.empty?
    end
    private_class_method :cache_directory_override

    def self.default_cache_directory
      File.join(Dir.home, '.ksm-ruby-cache')
    end
    private_class_method :default_cache_directory

    def self.cache_io_supported?
      File::ALT_SEPARATOR.nil? && File.const_defined?(:NOFOLLOW) && File.const_defined?(:NONBLOCK)
    end
    private_class_method :cache_io_supported?

    def self.safe_cache_path(create_directory: false)
      return skip_cache('this platform does not support the cache file checks') unless cache_io_supported?

      path = File.expand_path(cache_file_path)
      directory = File.dirname(path)
      parent = File.realpath(File.dirname(directory))
      return unless trusted_directory_tree?(parent)

      resolved_directory = File.join(parent, File.basename(directory))
      create = create_directory && !cache_directory_override && directory == File.expand_path(default_cache_directory)
      stat = cache_directory_stat(resolved_directory, create)
      unless stat.directory? && stat.owned? && (stat.mode & 0o077).zero?
        return skip_cache("#{directory} must be a directory with mode 0700 that the process user owns")
      end

      File.join(resolved_directory, File.basename(path))
    end
    private_class_method :safe_cache_path

    def self.cache_directory_stat(directory, create)
      File.lstat(directory)
    rescue Errno::ENOENT
      raise unless create

      begin
        Dir.mkdir(directory, 0o700)
      rescue Errno::EEXIST
        # Another writer can create the directory first.
      end
      File.lstat(directory)
    end
    private_class_method :cache_directory_stat

    def self.trusted_directory_tree?(directory)
      ancestors = [directory]
      while (parent = File.dirname(ancestors.last)) != ancestors.last
        ancestors << parent
      end

      ancestors.reverse_each.all? do |path|
        stat = File.lstat(path)
        # In a sticky directory, only a trusted owner can replace its entries.
        trusted = stat.directory? && (stat.owned? || stat.uid.zero?) &&
                  ((stat.mode & 0o022).zero? || stat.sticky?)
        trusted || skip_cache("another account can change #{path}")
      end
    end
    private_class_method :trusted_directory_tree?

    def self.with_cache_file
      path = safe_cache_path
      return unless path
      return skip_cache_file unless private_cache_file?(File.lstat(path))

      flags = File::RDONLY | File::NOFOLLOW | File::NONBLOCK
      File.open(path, flags) do |file|
        next skip_cache_file unless private_cache_file?(file.stat)

        yield file.binmode
      end
    end
    private_class_method :with_cache_file

    def self.private_cache_file?(stat)
      stat.file? && stat.owned? && (stat.mode & 0o077).zero?
    end
    private_class_method :private_cache_file?

    # The message names the configured path. The checked path differs from it when a parent directory is a link.
    def self.skip_cache_file
      skip_cache("#{File.expand_path(cache_file_path)} must be a file with mode 0600 that the process user owns")
    end
    private_class_method :skip_cache_file

    # Always returns nil. A check that fails returns this value, so the cache call does nothing.
    def self.skip_cache(reason)
      debug_warning { "Disk cache not used: #{reason}" }
      nil
    end
    private_class_method :skip_cache

    def self.warn_cache_error(action, error)
      debug_warning do
        "Failed to #{action} cache #{File.expand_path(cache_file_path)}: #{error.class}"
      rescue StandardError
        "Failed to #{action} cache: #{error.class}"
      end
    end
    private_class_method :warn_cache_error

    # With KSM_DEBUG set, writes the message to standard error. The message holds
    # paths and error types only. A failure here must not change the cache result.
    def self.debug_warning
      warn(yield) if ENV['KSM_DEBUG']
      nil
    rescue StandardError
      nil
    end
    private_class_method :debug_warning
  end

  # Caching post function for disaster recovery
  # Wraps the normal post_function to save responses and fall back to cache on network failure
  # Usage: KeeperSecretsManager.new(config: storage, custom_post_function: KeeperSecretsManager::CachingPostFunction)
  module CachingPostFunction
    # Post function that caches successful responses and falls back to cache on failure
    # This matches the pattern used in Python, JavaScript, Java, and .NET SDKs
    #
    # @param url [String] The API endpoint URL
    # @param transmission_key [Dto::TransmissionKey] The transmission key
    # @param encrypted_payload [Dto::EncryptedPayload] The encrypted payload with signature
    # @param verify_ssl_certs [Boolean] Whether to verify SSL certificates
    # @return [Dto::KSMHttpResponse] Response object
    def self.call(url, transmission_key, encrypted_payload, verify_ssl_certs = true)
      # Only get_secret replies use the cache. Other requests (for example get_folders)
      # go to the network, and they do not read or replace the cached reply.
      return make_http_request(url, transmission_key, encrypted_payload, verify_ssl_certs) unless cacheable_url?(url)

      # Try network request first
      begin
        # Call the static post_function
        response = make_http_request(url, transmission_key, encrypted_payload, verify_ssl_certs)

        # On success, save to cache (transmission key + encrypted response body)
        if response.success? && response.data
          cache_data = transmission_key.key + response.data
          Cache.save_cache(cache_data)
        end

        response
      rescue StandardError => e
        # Network failed - try to load from cache
        cached_data = Cache.get_cached_data

        if cached_data && cached_data.bytesize > 32
          # Extract cached transmission key and response data
          # First 32 bytes are the transmission key, rest is encrypted response
          cached_transmission_key = cached_data[0...32]
          cached_response_data = cached_data[32..-1]

          # Update the transmission key to match cached version
          transmission_key.key = cached_transmission_key

          # Return cached response as if it came from network
          Dto::KSMHttpResponse.new(
            status_code: 200,
            data: cached_response_data
          )
        else
          # No cache available - re-raise the original error
          raise e
        end
      end
    end

    # True when the URL is a get_secret request
    def self.cacheable_url?(url)
      URI.parse(url.to_s).path.to_s.end_with?('/get_secret')
    rescue URI::InvalidURIError
      false
    end
    private_class_method :cacheable_url?

    # Make HTTP request - extracted to be testable
    # This duplicates some logic from Core::SecretsManager#post_function
    # because that method is an instance method
    def self.make_http_request(url, transmission_key, encrypted_payload, verify_ssl_certs)
      require 'net/http'
      require 'uri'

      uri = URI(url)

      request = Net::HTTP::Post.new(uri)
      request['Content-Type'] = 'application/octet-stream'
      request['PublicKeyId'] = transmission_key.public_key_id.to_s
      request['TransmissionKey'] = Utils.bytes_to_base64(transmission_key.encrypted_key)
      request['Authorization'] = "Signature #{Utils.bytes_to_base64(encrypted_payload.signature)}"
      request['Content-Length'] = encrypted_payload.encrypted_payload.bytesize.to_s
      request.body = encrypted_payload.encrypted_payload

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true

      if verify_ssl_certs
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER

        # Set up certificate store with system defaults
        store = OpenSSL::X509::Store.new
        store.set_default_paths
        http.cert_store = store
      else
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
      end

      response = http.request(request)

      Dto::KSMHttpResponse.new(
        status_code: response.code.to_i,
        data: response.body,
        http_response: response
      )
    rescue StandardError => e
      raise NetworkError, "HTTP request failed: #{e.message}"
    end
  end
end
