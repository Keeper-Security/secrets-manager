require 'securerandom'
require_relative 'windows_security'

module KeeperSecretsManager
  class Cache
    # Disk cache storage for native Windows.
    #
    # The cache folder is AppData\Local\ksm-ruby-cache in the profile folder of the Windows account
    # that runs the SDK. Windows gives the profile folder from the account token, not from environment
    # variables. Before each operation, the store opens every folder on that path and keeps the
    # handles open until the operation ends. The handles do not share delete access, so no other
    # process can rename or remove those folders during the operation. The store then checks each
    # folder: no reparse point, a trusted owner, and no replace rights for other accounts.
    # The cache folder and each cache file must have the SDK account as owner and a protected DACL
    # for that account and LocalSystem only. If a check fails, the store skips the disk cache.
    #
    # The native calls come from an API object (WindowsNative on Windows), so specs can use a fake.
    class WindowsStore
      DIRECTORY_NAME = 'ksm-ruby-cache'.freeze
      ENTRY_NAME = 'ksm_cache.bin'.freeze
      LOCAL_APP_DATA = 'AppData\\Local'.freeze
      TEMP_PREFIX = 'ksm-cache-'.freeze
      TEMP_SUFFIX = '.tmp'.freeze

      DRIVE_FIXED = 3
      FILE_ATTRIBUTE_DIRECTORY = 0x10
      FILE_ATTRIBUTE_REPARSE_POINT = 0x400
      NOT_FOUND_ERRORS = [2, 3].freeze # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND

      # Local and domain accounts, and Microsoft Entra ID accounts.
      # Service accounts such as LocalSystem (S-1-5-18) or NT SERVICE\name (S-1-5-80-...) do not match.
      USER_SID_PATTERNS = [/\AS-1-5-21(?:-\d+){4,}\z/, /\AS-1-12-1(?:-\d+){4,}\z/].freeze
      DRIVE_PATH = /\A[A-Za-z]:\\/

      # An error from a native Windows call. code is the Win32 error code.
      class NativeError < StandardError
        attr_reader :code, :function

        def initialize(function, code)
          @function = function
          @code = code
          super("#{function} failed with Windows error #{code}")
        end
      end

      # The store cannot verify the cache location, so it skips the disk cache.
      class Skip < StandardError
        attr_reader :reason

        def initialize(reason)
          @reason = reason
          super(reason.to_s)
        end
      end

      # The cache folder or the cache entry does not exist.
      class NotFound < StandardError; end

      Location = Struct.new(:directory, :sid, :volume)

      def self.default
        new(WindowsNative.load)
      end

      # The default entry path, for display only. The store never reads this value.
      def self.display_path
        profile = native_profile
        base = "#{profile.chomp('\\')}\\#{LOCAL_APP_DATA}" unless profile.nil? || profile.strip.empty?
        base = ENV['LOCALAPPDATA'] if base.nil?
        base = Dir.home if base.nil? || base.strip.empty?
        "#{base.tr('/', '\\').chomp('\\')}\\#{DIRECTORY_NAME}\\#{ENTRY_NAME}"
      end

      # An asynchronous exception waits until the lookup ends, so the rescue clause does not see it.
      def self.native_profile
        Thread.handle_interrupt(Object => :never) do
          WindowsNative.load&.profile_directory
        rescue StandardError
          nil
        end
      end
      private_class_method :native_profile

      def initialize(api)
        @api = api
      end

      def save(data)
        bytes = data.to_s.b
        with_entry_errors('Failed to write cache') do
          with_cache_directory(create: true) { |location| write_entry(location, bytes) }
        end
      end

      def read
        with_entry_errors('Failed to read cache') do
          with_cache_directory(create: false) { |location| read_entry(location) }
        end
      end

      def exists?
        with_entry_errors(nil) do
          with_cache_directory(create: false) { |location| entry_exists?(location) }
        end == true
      end

      # Returns 1 when it removes the entry, as File.delete does on POSIX.
      def delete
        with_entry_errors('Failed to delete cache') do
          with_cache_directory(create: false) { |location| delete_entry(location) }
        end
      end

      # Returns :ok when the store can use the cache folder, or the reason why it skips the disk cache.
      def diagnose(create: false)
        Thread.handle_interrupt(Object => :never) do
          with_cache_directory(create: create) { :ok }
        rescue Skip => e
          e.reason
        rescue NotFound
          :not_found
        rescue StandardError
          :error
        end
      end

      private

      # Asynchronous exceptions (Thread#raise, Timeout, Thread#kill) wait until the operation ends. So the
      # ensure blocks close every handle first. The rescue clauses do not see those exceptions, so they reach
      # the caller. An exception from a signal handler, for example Interrupt, does not wait.
      def with_entry_errors(message)
        Thread.handle_interrupt(Object => :never) do
          yield
        rescue Skip, NotFound
          nil
        rescue StandardError
          warn message if message && ENV['KSM_DEBUG']
          nil
        end
      end

      def with_cache_directory(create:)
        handles = []
        location = open_cache_directory(handles, create)
        yield location
      ensure
        handles.reverse_each { |handle| @api.close(handle) }
      end

      def open_cache_directory(handles, create)
        raise Skip, :override if Cache.send(:cache_directory_override)
        raise Skip, :backend_unavailable unless @api
        raise Skip, :impersonation if @api.impersonating?

        sid = @api.process_user_sid
        raise Skip, :unsupported_identity unless USER_SID_PATTERNS.any? { |pattern| pattern.match?(sid) }

        base = checked_base_location
        raise Skip, :not_fixed_drive unless @api.drive_type(base[0, 3]) == DRIVE_FIXED

        volume = open_components(handles, base, sid)
        location = Location.new("#{base}\\#{DIRECTORY_NAME}", sid, volume)
        @api.create_directory(location.directory, WindowsSecurity.directory_sddl(sid)) if create
        handle = open_directory_or_not_found(location.directory)
        handles << handle
        check_private(handle, location, directory: true)
        raise Skip, :path_mismatch unless same_path?(@api.final_path(handle), location.directory)

        location
      end

      # Opens and checks each folder from the drive root to base. Returns the volume serial number.
      # A policy failure raises Skip. Other native errors reach the caller, as I/O errors do on POSIX.
      # The root rule is safe for a SUBST drive too: the final path check of the cache folder fails there.
      def open_components(handles, base, sid)
        volume = nil
        component_paths(base).each do |path|
          handle = open_component(path)
          handles << handle
          root = volume.nil?
          if root
            raise Skip, :not_ntfs unless @api.file_system_name(handle).to_s.casecmp?('NTFS')

            volume = @api.file_id(handle)[:volume]
          end
          check_component(handle, sid, volume, root: root)
        end
        volume
      end

      def component_paths(base)
        root = base[0, 3]
        base[3..].split('\\').each_with_object([root]) do |part, paths|
          paths << (paths.size == 1 ? "#{root}#{part}" : "#{paths.last}\\#{part}")
        end
      end

      # The local application data folder in the profile. The store does not use the LocalAppData
      # setting of the account, because the account can point it at another folder.
      def checked_base_location
        profile = normalized_location(@api.profile_directory)
        raise Skip, :location if profile.length <= 3

        "#{profile}\\#{LOCAL_APP_DATA}"
      end

      def normalized_location(path)
        path = path.to_s.encode('UTF-8')
        raise Skip, :location unless DRIVE_PATH.match?(path) && !path.include?('/')

        path = path.chomp('\\') if path.length > 3
        parts = path[3..].to_s.split('\\', -1)
        invalid = path[2..].include?(':') || parts.any? do |part|
          part.empty? || part == '.' || part == '..' || part.end_with?(' ', '.')
        end
        raise Skip, :location if invalid

        path
      end

      def same_path?(left, right)
        left.is_a?(String) && right.is_a?(String) && left.encode('UTF-8').casecmp?(right.encode('UTF-8')) == true
      end

      def open_component(path)
        @api.open_directory(path)
      rescue NativeError => e
        raise Skip, :location_missing if NOT_FOUND_ERRORS.include?(e.code)

        raise
      end

      def open_directory_or_not_found(path)
        @api.open_directory(path)
      rescue NativeError => e
        raise NotFound if NOT_FOUND_ERRORS.include?(e.code)

        raise
      end

      def check_component(handle, sid, volume, root:)
        raise Skip, :component_type unless directory?(@api.attributes(handle))
        raise Skip, :volume_change unless @api.file_id(handle)[:volume] == volume

        problem = WindowsSecurity.component_problem(@api.security(handle), sid, root: root)
        raise Skip, problem if problem
      end

      # A cache file must have exactly one name, so no other folder holds a hard link to it.
      def check_private(handle, location, directory:)
        attributes = @api.attributes(handle)
        raise Skip, :private_type unless directory ? directory?(attributes) : file?(attributes)

        id = @api.file_id(handle)
        raise Skip, :volume_change unless id[:volume] == location.volume
        raise Skip, :private_links unless directory || id[:links] == 1
        raise Skip, :private_security unless WindowsSecurity.private_descriptor?(@api.security(handle), location.sid)
      end

      def directory?(attributes)
        (attributes & FILE_ATTRIBUTE_DIRECTORY).nonzero? && (attributes & FILE_ATTRIBUTE_REPARSE_POINT).zero?
      end

      def file?(attributes)
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)).zero?
      end

      def entry_path(location)
        "#{location.directory}\\#{ENTRY_NAME}"
      end

      def open_entry(location, purpose)
        @api.open_file(entry_path(location), purpose)
      rescue NativeError => e
        raise NotFound if NOT_FOUND_ERRORS.include?(e.code)

        raise
      end

      # Writes a private temporary file, then renames it over the entry. If a step fails before the
      # rename, the store removes the temporary file and the previous entry stays as it was.
      # The rename uses the full entry path. The open folder handles keep each folder on it in place.
      def write_entry(location, bytes)
        temp = "#{location.directory}\\#{TEMP_PREFIX}#{SecureRandom.hex(16)}#{TEMP_SUFFIX}"
        handle = @api.create_file(temp, WindowsSecurity.file_sddl(location.sid))
        replaced = false
        begin
          check_private(handle, location, directory: false)
          @api.write(handle, bytes)
          @api.flush(handle)
          @api.replace(handle, entry_path(location))
          replaced = true
        ensure
          begin
            discard(handle, temp) unless replaced
          ensure
            @api.close(handle)
          end
        end
        bytes.bytesize
      end

      # Deletes the temporary file only while the handle still has the temporary name. After the rename,
      # the handle names the new entry, so the store keeps that file. If the name check fails, the store
      # deletes nothing.
      def discard(handle, temp)
        @api.delete(handle) if same_path?(@api.final_path(handle), temp)
      rescue StandardError
        nil
      end

      def read_entry(location)
        handle = open_entry(location, :read)
        begin
          check_private(handle, location, directory: false)
          size = @api.size(handle)
          data = @api.read(handle, size)
          raise IOError, 'Short cache read' unless data.bytesize == size

          data
        ensure
          @api.close(handle)
        end
      end

      def entry_exists?(location)
        handle = open_entry(location, :probe)
        begin
          check_private(handle, location, directory: false)
          true
        ensure
          @api.close(handle)
        end
      end

      def delete_entry(location)
        handle = open_entry(location, :delete)
        begin
          check_private(handle, location, directory: false)
          @api.delete(handle)
          1
        ensure
          @api.close(handle)
        end
      end
    end
  end
end
