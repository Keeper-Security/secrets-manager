module KeeperSecretsManager
  class Cache
    # Reads and builds the Windows security data that the native Windows cache store checks.
    # This module is plain Ruby, so the specs run it on every platform.
    module WindowsSecurity
      SYSTEM_SID = 'S-1-5-18'.freeze
      ADMINISTRATORS_SID = 'S-1-5-32-544'.freeze
      TRUSTED_INSTALLER_SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'.freeze
      CREATOR_OWNER_SID = 'S-1-3-0'.freeze
      CREATOR_GROUP_SID = 'S-1-3-1'.freeze
      OWNER_RIGHTS_SID = 'S-1-3-4'.freeze

      ACCESS_ALLOWED_ACE_TYPE = 0x00
      ACCESS_DENIED_ACE_TYPE = 0x01
      ALLOW_ACE_TYPES = [0x00, 0x05, 0x09, 0x0B].freeze
      DENY_ACE_TYPES = [0x01, 0x06, 0x0A, 0x0C].freeze
      OBJECT_ACE_TYPES = [0x05, 0x06, 0x0B, 0x0C].freeze
      ACE_OBJECT_TYPE_PRESENT = 0x1
      ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x2

      INHERIT_ONLY_ACE = 0x08
      INHERITED_ACE = 0x10

      SE_DACL_PRESENT = 0x0004
      SE_DACL_PROTECTED = 0x1000

      DELETE = 0x0001_0000
      WRITE_DAC = 0x0004_0000
      WRITE_OWNER = 0x0008_0000
      MAXIMUM_ALLOWED = 0x0200_0000
      GENERIC_ALL = 0x1000_0000
      GENERIC_EXECUTE = 0x2000_0000
      GENERIC_WRITE = 0x4000_0000
      GENERIC_READ = 0x8000_0000
      FILE_DELETE_CHILD = 0x0000_0040
      FILE_ALL_ACCESS = 0x001F_01FF
      FILE_GENERIC_READ = 0x0012_0089
      FILE_GENERIC_WRITE = 0x0012_0116
      FILE_GENERIC_EXECUTE = 0x0012_00A0
      GENERIC_RIGHTS = GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE | GENERIC_READ

      # Rights that let an account replace, move or remove a folder entry, or change who can do it.
      REPLACE_RIGHTS = DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD
      # No account can rename or remove the root folder of a volume, so DELETE on the root is not a risk.
      ROOT_REPLACE_RIGHTS = REPLACE_RIGHTS & ~DELETE

      # Accounts that may own a parent folder of the cache folder, or hold replace rights on it.
      TRUSTED_COMPONENT_SIDS = [SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID].freeze
      # These SIDs do not match an account in an access check on the folder itself.
      # OWNER RIGHTS applies to the owner, and the owner must already be trusted.
      PLACEHOLDER_SIDS = [CREATOR_OWNER_SID, CREATOR_GROUP_SID, OWNER_RIGHTS_SID].freeze

      SID_PATTERN = /\AS-1(?:-\d+)+\z/
      MAX_SUB_AUTHORITIES = 15

      Ace = Struct.new(:type, :flags, :mask, :sid, keyword_init: true)

      # Converts binary SID bytes to the string form, for example "S-1-5-18".
      def self.sid_to_string(bytes)
        bytes = bytes.to_s.b
        raise ArgumentError, 'Invalid SID' if bytes.bytesize < 8

        revision = bytes.getbyte(0)
        count = bytes.getbyte(1)
        unless revision == 1 && count <= MAX_SUB_AUTHORITIES && bytes.bytesize == 8 + (4 * count)
          raise ArgumentError, 'Invalid SID'
        end

        authority = bytes.byteslice(2, 6).unpack('C6').inject(0) { |value, byte| (value << 8) | byte }
        authority_text = authority < 2**32 ? authority.to_s : format('0x%012X', authority)
        (['S', revision, authority_text] + bytes.byteslice(8, 4 * count).unpack('V*')).join('-')
      end

      # Returns the byte length of the SID that starts at offset, or raises ArgumentError.
      def self.sid_length(bytes, offset = 0)
        raise ArgumentError, 'Invalid SID' if offset + 8 > bytes.bytesize

        count = bytes.getbyte(offset + 1)
        raise ArgumentError, 'Invalid SID' if count > MAX_SUB_AUTHORITIES

        length = 8 + (4 * count)
        raise ArgumentError, 'Invalid SID' if offset + length > bytes.bytesize

        length
      end

      # Parses the bytes of an ACL into a list of Ace values.
      # The SID of an ACE type that this module does not know is nil.
      def self.parse_acl(bytes)
        bytes = bytes.to_s.b
        raise ArgumentError, 'Invalid ACL' if bytes.bytesize < 8

        size, count = bytes.byteslice(2, 4).unpack('vv')
        raise ArgumentError, 'Invalid ACL' if size < 8 || size > bytes.bytesize

        offset = 8
        Array.new(count) do
          raise ArgumentError, 'Invalid ACL' if offset + 8 > size

          type, flags, ace_size = bytes.byteslice(offset, 4).unpack('CCv')
          raise ArgumentError, 'Invalid ACL' if ace_size < 8 || offset + ace_size > size

          ace = parse_ace(type, flags, bytes.byteslice(offset, ace_size))
          offset += ace_size
          ace
        end
      end

      def self.parse_ace(type, flags, ace)
        mask = ace.byteslice(4, 4).unpack1('V')
        sid_offset = 8
        if OBJECT_ACE_TYPES.include?(type)
          raise ArgumentError, 'Invalid ACL' if ace.bytesize < 12

          object_flags = ace.byteslice(8, 4).unpack1('V')
          sid_offset = 12
          sid_offset += 16 if (object_flags & ACE_OBJECT_TYPE_PRESENT).nonzero?
          sid_offset += 16 if (object_flags & ACE_INHERITED_OBJECT_TYPE_PRESENT).nonzero?
        end
        sid = nil
        if ALLOW_ACE_TYPES.include?(type) || DENY_ACE_TYPES.include?(type)
          sid = sid_to_string(ace.byteslice(sid_offset, sid_length(ace, sid_offset)))
        end
        Ace.new(type: type, flags: flags, mask: mask, sid: sid)
      end
      private_class_method :parse_ace

      # Maps the generic rights in an ACE mask to the file rights that they grant.
      def self.mapped_mask(mask)
        mapped = mask & ~GENERIC_RIGHTS & ~MAXIMUM_ALLOWED
        mapped |= FILE_ALL_ACCESS if (mask & (GENERIC_ALL | MAXIMUM_ALLOWED)).nonzero?
        mapped |= FILE_GENERIC_EXECUTE if (mask & GENERIC_EXECUTE).nonzero?
        mapped |= FILE_GENERIC_WRITE if (mask & GENERIC_WRITE).nonzero?
        mapped |= FILE_GENERIC_READ if (mask & GENERIC_READ).nonzero?
        mapped
      end

      # The security descriptor for a new cache folder: owner and full control for the SDK
      # identity, full control for LocalSystem, no inherited entries.
      def self.directory_sddl(sid)
        check_sid(sid)
        "O:#{sid}D:P(A;OICI;FA;;;#{sid})(A;OICI;FA;;;SY)"
      end

      # The security descriptor for a new cache file, including a temporary file.
      def self.file_sddl(sid)
        check_sid(sid)
        "O:#{sid}D:P(A;;FA;;;#{sid})(A;;FA;;;SY)"
      end

      def self.check_sid(sid)
        raise ArgumentError, 'Invalid SID' unless sid.is_a?(String) && SID_PATTERN.match?(sid)
      end
      private_class_method :check_sid

      # True when the descriptor has the expected owner and a protected DACL whose entries all allow
      # access to the SDK identity or LocalSystem only. Each entry must be explicit, not inherited.
      # security is a Hash with :owner (SID string), :control (Integer) and :dacl (nil or Ace list).
      def self.private_descriptor?(security, sid)
        return false unless security[:owner] == sid

        control = security[:control].to_i
        return false if (control & SE_DACL_PRESENT).zero? || (control & SE_DACL_PROTECTED).zero?

        aces = security[:dacl]
        return false if aces.nil? || aces.empty?

        allowed = [sid, SYSTEM_SID]
        aces.all? do |ace|
          ace.type == ACCESS_ALLOWED_ACE_TYPE && (ace.flags & INHERITED_ACE).zero? && allowed.include?(ace.sid)
        end
      end

      # Checks a parent folder of the cache folder. Returns nil when only trusted accounts can replace,
      # move or remove it or its entries, or a reason symbol. Deny entries are ignored, so the result can
      # only be stricter than the real access check. An entry type that this module does not know fails.
      # Set root for the root folder of the volume.
      def self.component_problem(security, sid, root: false)
        trusted = [sid] + TRUSTED_COMPONENT_SIDS
        return :component_owner unless trusted.include?(security[:owner])

        aces = security[:dacl]
        return :component_dacl if aces.nil?

        rights = root ? ROOT_REPLACE_RIGHTS : REPLACE_RIGHTS
        aces.each do |ace|
          next if DENY_ACE_TYPES.include?(ace.type)
          return :component_ace unless ALLOW_ACE_TYPES.include?(ace.type) && ace.sid
          next if (ace.flags & INHERIT_ONLY_ACE).nonzero?
          next if trusted.include?(ace.sid) || PLACEHOLDER_SIDS.include?(ace.sid)
          return :component_rights if (mapped_mask(ace.mask) & rights).nonzero?
        end
        nil
      end
    end
  end
end
