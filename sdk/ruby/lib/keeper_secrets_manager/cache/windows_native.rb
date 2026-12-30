module KeeperSecretsManager
  class Cache
    # Native Windows calls for WindowsStore, made through Fiddle.
    #
    # This file does not load Fiddle. WindowsNative.load loads it on 64-bit (x64) native Windows only.
    # If Fiddle or a Windows function is not available, load returns nil and the SDK skips the disk
    # cache. Most functions keep the GVL during the call, so Fiddle reads the Windows error code directly
    # after the call. The functions in RELEASE_GVL release it. Windows writes only to memory from
    # Fiddle::Pointer.malloc, which Ruby never moves.
    class WindowsNative
      LOAD_LOCK = Mutex.new
      PLATFORM = /\Ax64-(?:mingw|mswin)/

      GENERIC_READ = 0x8000_0000
      GENERIC_WRITE = 0x4000_0000
      DELETE = 0x0001_0000
      READ_CONTROL = 0x0002_0000
      FILE_TRAVERSE = 0x0020
      FILE_READ_ATTRIBUTES = 0x0080
      FILE_WRITE_ATTRIBUTES = 0x0100

      FILE_SHARE_READ = 0x1
      FILE_SHARE_WRITE = 0x2
      FILE_SHARE_DELETE = 0x4

      CREATE_NEW = 1
      OPEN_EXISTING = 3
      FILE_ATTRIBUTE_NORMAL = 0x80
      FILE_FLAG_OPEN_REPARSE_POINT = 0x0020_0000
      FILE_FLAG_BACKUP_SEMANTICS = 0x0200_0000
      INVALID_HANDLE_VALUE = -1

      TOKEN_QUERY = 0x0008
      TOKEN_USER_CLASS = 1
      TOKEN_USER_BUFFER_SIZE = 256

      SE_FILE_OBJECT = 1
      OWNER_SECURITY_INFORMATION = 0x1
      DACL_SECURITY_INFORMATION = 0x4
      SDDL_REVISION_1 = 1

      # FILE_INFO_BY_HANDLE_CLASS values.
      FILE_RENAME_INFO = 3
      FILE_DISPOSITION_INFO = 4
      FILE_ATTRIBUTE_TAG_INFO = 9
      FILE_DISPOSITION_INFO_EX = 21
      FILE_RENAME_INFO_EX = 22

      FILE_RENAME_FLAG_REPLACE_IF_EXISTS = 0x1
      FILE_RENAME_FLAG_POSIX_SEMANTICS = 0x2
      FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE = 0x40
      FILE_DISPOSITION_FLAG_DELETE = 0x1
      FILE_DISPOSITION_FLAG_POSIX_SEMANTICS = 0x2
      FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE = 0x10

      FILE_NAME_NORMALIZED = 0x0
      VOLUME_NAME_DOS = 0x0

      ERROR_INVALID_FUNCTION = 1
      ERROR_ACCESS_DENIED = 5
      ERROR_NOT_SUPPORTED = 50
      ERROR_INVALID_PARAMETER = 87
      ERROR_INSUFFICIENT_BUFFER = 122
      ERROR_ALREADY_EXISTS = 183
      ERROR_NO_TOKEN = 1008
      ERROR_INVALID_SID = 1337
      # A Windows version or a file system without the POSIX rename and delete flags returns one of these.
      LEGACY_FALLBACK_ERRORS = [ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER].freeze

      MAX_PATH_CHARS = 260
      MAX_WIDE_PATH_CHARS = 32_768
      IO_CHUNK_SIZE = 64 * 1024 * 1024

      LONG_PATH_PREFIX = '\\\\?\\'.freeze
      LONG_UNC_PREFIX = '\\\\?\\UNC\\'.freeze

      # Access and share modes for an existing cache entry. The read mode shares delete access, so a
      # writer can replace the entry while a reader has it open.
      OPEN_MODES = {
        read: [GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_DELETE],
        probe: [READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE],
        # Windows deletes a read-only entry only through a handle that can change attributes.
        delete: [DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE]
      }.freeze

      LIBRARIES = { kernel32: 'kernel32.dll', advapi32: 'advapi32.dll', userenv: 'userenv.dll' }.freeze

      # name => [library, argument types, return type]. A handle is signed, so INVALID_HANDLE_VALUE is -1.
      # An address is a pointer value that Windows returned.
      FUNCTIONS = {
        GetSystemDirectoryW: [:kernel32, %i[pointer dword], :dword],
        GetCurrentProcess: [:kernel32, [], :handle],
        GetCurrentThread: [:kernel32, [], :handle],
        CloseHandle: [:kernel32, %i[handle], :int],
        CreateFileW: [:kernel32, %i[pointer dword dword pointer dword dword handle], :handle],
        CreateDirectoryW: [:kernel32, %i[pointer pointer], :int],
        GetDriveTypeW: [:kernel32, %i[pointer], :dword],
        GetFileInformationByHandle: [:kernel32, %i[handle pointer], :int],
        GetFileInformationByHandleEx: [:kernel32, %i[handle int pointer dword], :int],
        SetFileInformationByHandle: [:kernel32, %i[handle int pointer dword], :int],
        GetFinalPathNameByHandleW: [:kernel32, %i[handle pointer dword dword], :dword],
        GetVolumeInformationByHandleW: [:kernel32, %i[handle pointer dword pointer pointer pointer pointer dword],
                                        :int],
        WriteFile: [:kernel32, %i[handle pointer dword pointer pointer], :int],
        ReadFile: [:kernel32, %i[handle pointer dword pointer pointer], :int],
        FlushFileBuffers: [:kernel32, %i[handle], :int],
        GetFileSizeEx: [:kernel32, %i[handle pointer], :int],
        LocalFree: [:kernel32, %i[address], :address],
        OpenProcessToken: [:advapi32, %i[handle dword pointer], :int],
        OpenThreadToken: [:advapi32, %i[handle dword int pointer], :int],
        GetTokenInformation: [:advapi32, %i[handle int pointer dword pointer], :int],
        IsValidSid: [:advapi32, %i[address], :int],
        GetLengthSid: [:advapi32, %i[address], :dword],
        ConvertStringSecurityDescriptorToSecurityDescriptorW: [:advapi32, %i[pointer dword pointer pointer], :int],
        GetSecurityInfo: [:advapi32, %i[handle int dword pointer pointer pointer pointer pointer], :dword],
        GetSecurityDescriptorControl: [:advapi32, %i[address pointer pointer], :int],
        GetUserProfileDirectoryW: [:userenv, %i[handle pointer pointer], :int]
      }.freeze

      # These functions release the GVL, so other Ruby threads run while Windows writes to the disk.
      # FlushFileBuffers takes only a handle, so Windows uses no Ruby memory during the call.
      # Fiddle reads the error code after the thread gets the GVL again, so the code can be wrong.
      # No decision uses that code.
      RELEASE_GVL = %i[FlushFileBuffers].freeze

      # Returns the native API, or nil when it cannot load. The result is kept for the process.
      # A signal handler cannot lock a Mutex, so load reads a kept result without the lock. Without a kept
      # result, a signal handler gets nil, and load keeps nothing. An asynchronous exception waits until the
      # build ends, so it cannot make load keep nil. The rescue clause does not see that exception.
      def self.load
        return @instance if defined?(@instance)

        Thread.handle_interrupt(Object => :never) do
          LOAD_LOCK.synchronize do
            @instance = build unless defined?(@instance)
            @instance
          end
        rescue ThreadError
          nil
        end
      end

      # Never read the message of the error here: on Ruby 3.4 and later that can print a warning.
      def self.build
        return nil unless RUBY_ENGINE == 'ruby' && PLATFORM.match?(RUBY_PLATFORM)

        require 'fiddle'
        new
      rescue LoadError, NotImplementedError, StandardError => e
        warn "Failed to load the Windows cache backend (#{e.class})" if ENV['KSM_DEBUG']
        nil
      end
      private_class_method :build

      def self.reset_for_tests
        LOAD_LOCK.synchronize { remove_instance_variable(:@instance) if defined?(@instance) }
      end
      private_class_method :reset_for_tests

      # UTF-16LE bytes with a terminating NUL, for a Windows W function.
      def self.wide(text)
        "#{text}\0".encode(Encoding::UTF_16LE)
      end

      # Converts UTF-16LE bytes to UTF-8. The text ends at the first NUL character.
      def self.from_wide(bytes)
        units = bytes.to_s.b.unpack('v*')
        length = units.index(0) || units.length
        units.first(length).pack('v*').force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8)
      end

      # Adds the \\?\ prefix, so Windows uses the drive path as it is.
      def self.long_path(path)
        path.start_with?(LONG_PATH_PREFIX) ? path : "#{LONG_PATH_PREFIX}#{path}"
      end

      # Removes the \\?\ prefix that GetFinalPathNameByHandleW adds. A network path keeps the \\ form.
      def self.strip_long_path(path)
        return "\\\\#{path[LONG_UNC_PREFIX.length..]}" if path.start_with?(LONG_UNC_PREFIX)
        return path[LONG_PATH_PREFIX.length..] if path.start_with?(LONG_PATH_PREFIX)

        path
      end

      # SECURITY_ATTRIBUTES (x64) with the descriptor address. bInheritHandle is FALSE.
      def self.security_attributes(descriptor)
        [24, descriptor, 0].pack('Vx4Q<Vx4')
      end

      # FILE_RENAME_INFO (x64) for target, with flags in the first field and no root folder handle.
      def self.rename_information(target, flags)
        name = target.encode(Encoding::UTF_16LE).b
        data = [flags, 0, name.bytesize].pack('Vx4Q<V') + name + "\0\0".b
        data << ("\0".b * (24 - data.bytesize)) if data.bytesize < 24
        data
      end

      # Reads BY_HANDLE_FILE_INFORMATION.
      def self.file_information(bytes)
        _attributes, volume, _size_high, _size_low, links, index_high, index_low = bytes.unpack('Vx24V6')
        { volume: volume, index: (index_high << 32) | index_low, links: links }
      end

      def initialize
        raise NotImplementedError, 'The Windows cache backend needs 64-bit Ruby' unless Fiddle::SIZEOF_VOIDP == 8

        @types = {
          void: Fiddle::TYPE_VOID,
          int: Fiddle::TYPE_INT,
          dword: -Fiddle::TYPE_INT,
          handle: Fiddle::TYPE_INTPTR_T,
          address: -Fiddle::TYPE_INTPTR_T,
          pointer: Fiddle::TYPE_VOIDP
        }
        # 64-bit Windows has one calling convention, and Fiddle has no STDCALL there.
        @abi = Fiddle::Function::DEFAULT
        @functions = {}
        @libraries = { kernel32: Fiddle.dlopen(LIBRARIES[:kernel32]) }
        FUNCTIONS.each { |name, spec| bind(name, *spec) if spec[0] == :kernel32 }
        system = system_directory
        LIBRARIES.each { |key, file| @libraries[key] ||= Fiddle.dlopen("#{system}\\#{file}") }
        FUNCTIONS.each { |name, spec| bind(name, *spec) unless spec[0] == :kernel32 }
      end

      def impersonating?
        token = buffer(8)
        if call(:OpenThreadToken, call(:GetCurrentThread), TOKEN_QUERY, 1, token).zero?
          code = last_error
          return false if code == ERROR_NO_TOKEN

          raise WindowsStore::NativeError.new('OpenThreadToken', code)
        end
        close(pointer_value(token))
        true
      end

      def process_user_sid
        with_process_token do |token|
          info = buffer(TOKEN_USER_BUFFER_SIZE)
          check(:GetTokenInformation,
                call(:GetTokenInformation, token, TOKEN_USER_CLASS, info, TOKEN_USER_BUFFER_SIZE, buffer(4)))
          sid = sid_string(pointer_value(info))
          raise WindowsStore::NativeError.new('GetTokenInformation', ERROR_INVALID_SID) unless sid

          sid
        end
      end

      # The profile folder of the process account, as GetUserProfileDirectoryW gives it for the process token.
      def profile_directory
        with_process_token do |token|
          size = MAX_PATH_CHARS
          loop do
            path = buffer(size * 2)
            count = buffer(4)
            count[0, 4] = [size].pack('V')
            if call(:GetUserProfileDirectoryW, token, path, count).nonzero?
              break self.class.from_wide(path[0, size * 2])
            end

            code = last_error
            needed = count[0, 4].unpack1('V')
            unless code == ERROR_INSUFFICIENT_BUFFER && needed > size && needed <= MAX_WIDE_PATH_CHARS
              raise WindowsStore::NativeError.new('GetUserProfileDirectoryW', code)
            end

            size = needed
          end
        end
      end

      def drive_type(root)
        call(:GetDriveTypeW, self.class.wide(root))
      end

      # Opens a folder without following a reparse point. The handle does not share delete access, so
      # no other process can rename or remove the folder while the handle is open. FILE_TRAVERSE makes
      # Windows count the handle in that share check.
      def open_directory(path)
        create_handle(path, FILE_TRAVERSE | READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
      end

      # Returns true when the folder is new, or false when the name already exists.
      def create_directory(path, sddl)
        with_security_attributes(sddl) do |attributes|
          next true if call(:CreateDirectoryW, self.class.wide(self.class.long_path(path)), attributes).nonzero?

          code = last_error
          next false if code == ERROR_ALREADY_EXISTS

          raise WindowsStore::NativeError.new('CreateDirectoryW', code)
        end
      end

      def attributes(handle)
        info = buffer(8)
        check(:GetFileInformationByHandleEx,
              call(:GetFileInformationByHandleEx, handle, FILE_ATTRIBUTE_TAG_INFO, info, 8))
        info[0, 4].unpack1('V')
      end

      def file_id(handle)
        info = buffer(52)
        check(:GetFileInformationByHandle, call(:GetFileInformationByHandle, handle, info))
        self.class.file_information(info[0, 52])
      end

      def final_path(handle)
        size = MAX_PATH_CHARS
        loop do
          path = buffer(size * 2)
          length = call(:GetFinalPathNameByHandleW, handle, path, size, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)
          raise WindowsStore::NativeError.new('GetFinalPathNameByHandleW', last_error) if length.zero?
          break self.class.strip_long_path(self.class.from_wide(path[0, length * 2])) if length < size
          if length > MAX_WIDE_PATH_CHARS
            raise WindowsStore::NativeError.new('GetFinalPathNameByHandleW', ERROR_INSUFFICIENT_BUFFER)
          end

          size = length
        end
      end

      def file_system_name(handle)
        size = MAX_PATH_CHARS + 1
        name = buffer(size * 2)
        check(:GetVolumeInformationByHandleW,
              call(:GetVolumeInformationByHandleW, handle, nil, 0, nil, nil, nil, name, size))
        self.class.from_wide(name[0, size * 2])
      end

      # Returns { owner:, control:, dacl: }. dacl is nil for a missing or NULL DACL.
      # GetSecurityInfo returns its error code; it does not set the last error.
      def security(handle)
        owner = buffer(8)
        dacl = buffer(8)
        descriptor = buffer(8)
        code = call(:GetSecurityInfo, handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    owner, nil, dacl, nil, descriptor)
        raise WindowsStore::NativeError.new('GetSecurityInfo', code) unless code.zero?

        address = pointer_value(descriptor)
        begin
          control = buffer(2)
          check(:GetSecurityDescriptorControl, call(:GetSecurityDescriptorControl, address, control, buffer(4)))
          { owner: sid_string(pointer_value(owner)), control: control[0, 2].unpack1('v'),
            dacl: acl_entries(pointer_value(dacl)) }
        ensure
          call(:LocalFree, address) unless address.zero?
        end
      end

      # Creates a new file with the descriptor. The handle shares nothing. CREATE_NEW with
      # FILE_FLAG_OPEN_REPARSE_POINT fails on any existing name, also a link, and never follows it.
      def create_file(path, sddl)
        with_security_attributes(sddl) do |attributes|
          create_handle(path, GENERIC_WRITE | DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES, 0, CREATE_NEW,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, attributes)
        end
      end

      def open_file(path, purpose)
        access, share = OPEN_MODES.fetch(purpose)
        create_handle(path, access, share, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)
      end

      def write(handle, data)
        offset = 0
        while offset < data.bytesize
          length = [data.bytesize - offset, IO_CHUNK_SIZE].min
          chunk = offset.zero? && length == data.bytesize ? data : data.byteslice(offset, length)
          written = buffer(4)
          check(:WriteFile, call(:WriteFile, handle, chunk, length, written, nil))
          count = written[0, 4].unpack1('V')
          raise IOError, 'Short cache write' if count.zero?

          offset += count
        end
        offset
      end

      def flush(handle)
        check(:FlushFileBuffers, call(:FlushFileBuffers, handle))
        nil
      end

      def size(handle)
        value = buffer(8)
        check(:GetFileSizeEx, call(:GetFileSizeEx, handle, value))
        value[0, 8].unpack1('q<')
      end

      # Reads up to size bytes. A shorter result means the file ended first.
      def read(handle, size)
        data = String.new(capacity: size, encoding: Encoding::BINARY)
        while data.bytesize < size
          length = [size - data.bytesize, IO_CHUNK_SIZE].min
          chunk = buffer(length)
          count = buffer(4)
          check(:ReadFile, call(:ReadFile, handle, chunk, length, count, nil))
          received = count[0, 4].unpack1('V')
          break if received.zero?

          data << chunk[0, received]
        end
        data
      end

      # Renames the open file to target, a full path in the same folder, and replaces a file with that
      # name. The POSIX flag lets the rename replace an entry that a reader has open. Without it, the
      # rename fails while the entry is open, and the store keeps the old entry.
      def replace(handle, target)
        name = self.class.long_path(target)
        flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS
        return nil if set_information(handle, FILE_RENAME_INFO_EX, self.class.rename_information(name, flags))

        # A read-only entry stops the rename with access denied. Then the rename runs again with the flag
        # that tells Windows to ignore the read-only attribute.
        if last_error == ERROR_ACCESS_DENIED
          ignore = self.class.rename_information(name, flags | FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE)
          return nil if set_information(handle, FILE_RENAME_INFO_EX, ignore)
        end

        legacy_fallback('SetFileInformationByHandle')
        legacy = self.class.rename_information(name, FILE_RENAME_FLAG_REPLACE_IF_EXISTS)
        return nil if set_information(handle, FILE_RENAME_INFO, legacy)

        raise WindowsStore::NativeError.new('SetFileInformationByHandle', last_error)
      end

      # Marks the open file for deletion. With the POSIX flag, Windows removes the name when this handle
      # closes, also when a reader has the file open.
      def delete(handle)
        flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
        return nil if set_information(handle, FILE_DISPOSITION_INFO_EX, [flags].pack('V'))

        # A read-only entry stops the delete with access denied. Then the delete runs again with the flag
        # that tells Windows to ignore the read-only attribute.
        if last_error == ERROR_ACCESS_DENIED
          ignore = flags | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
          return nil if set_information(handle, FILE_DISPOSITION_INFO_EX, [ignore].pack('V'))
        end

        legacy_fallback('SetFileInformationByHandle')
        return nil if set_information(handle, FILE_DISPOSITION_INFO, "\x01".b)

        raise WindowsStore::NativeError.new('SetFileInformationByHandle', last_error)
      end

      def close(handle)
        return nil if handle.nil? || handle.zero? || handle == INVALID_HANDLE_VALUE

        call(:CloseHandle, handle)
        nil
      rescue StandardError
        nil
      end

      private

      def bind(name, library, arguments, result)
        address = @libraries.fetch(library)[name.to_s]
        @functions[name] = Fiddle::Function.new(address, arguments.map { |type| @types.fetch(type) },
                                                @types.fetch(result), @abi, need_gvl: !RELEASE_GVL.include?(name))
      end

      def call(name, *arguments)
        @functions.fetch(name).call(*arguments)
      end

      # Read this directly after the call that failed, before any other Fiddle call.
      def last_error
        Fiddle.win32_last_error.to_i
      end

      def check(name, result)
        raise WindowsStore::NativeError.new(name.to_s, last_error) if result.zero?

        result
      end

      # Raises the last error unless it shows that Windows does not support the POSIX flags.
      def legacy_fallback(function)
        code = last_error
        raise WindowsStore::NativeError.new(function, code) unless LEGACY_FALLBACK_ERRORS.include?(code)
      end

      def set_information(handle, information_class, data)
        call(:SetFileInformationByHandle, handle, information_class, memory(data), data.bytesize).nonzero?
      end

      # Zero-filled memory that Ruby frees after use.
      def buffer(size)
        Fiddle::Pointer.malloc(size, Fiddle::RUBY_FREE)
      end

      def memory(bytes)
        pointer = buffer(bytes.bytesize)
        pointer[0, bytes.bytesize] = bytes
        pointer
      end

      def pointer_value(pointer)
        pointer[0, 8].unpack1('Q<')
      end

      def system_directory
        size = MAX_PATH_CHARS
        path = buffer(size * 2)
        length = call(:GetSystemDirectoryW, path, size)
        raise WindowsStore::NativeError.new('GetSystemDirectoryW', last_error) if length.zero? || length >= size

        self.class.from_wide(path[0, length * 2])
      end

      def create_handle(path, access, share, disposition, flags, attributes = nil)
        handle = call(:CreateFileW, self.class.wide(self.class.long_path(path)), access, share, attributes,
                      disposition, flags, 0)
        raise WindowsStore::NativeError.new('CreateFileW', last_error) if handle == INVALID_HANDLE_VALUE || handle.zero?

        handle
      end

      def with_process_token
        out = buffer(8)
        check(:OpenProcessToken, call(:OpenProcessToken, call(:GetCurrentProcess), TOKEN_QUERY, out))
        token = pointer_value(out)
        begin
          yield token
        ensure
          close(token)
        end
      end

      def with_security_attributes(sddl)
        out = buffer(8)
        check(:ConvertStringSecurityDescriptorToSecurityDescriptorW,
              call(:ConvertStringSecurityDescriptorToSecurityDescriptorW, self.class.wide(sddl), SDDL_REVISION_1, out,
                   nil))
        descriptor = pointer_value(out)
        begin
          yield memory(self.class.security_attributes(descriptor))
        ensure
          call(:LocalFree, descriptor)
        end
      end

      def sid_string(address)
        return nil if address.zero?
        raise WindowsStore::NativeError.new('IsValidSid', ERROR_INVALID_SID) if call(:IsValidSid, address).zero?

        WindowsSecurity.sid_to_string(Fiddle::Pointer.new(address)[0, call(:GetLengthSid, address)])
      end

      def acl_entries(address)
        return nil if address.zero?

        pointer = Fiddle::Pointer.new(address)
        WindowsSecurity.parse_acl(pointer[0, pointer[0, 4].unpack1('x2v')])
      end
    end
  end
end
