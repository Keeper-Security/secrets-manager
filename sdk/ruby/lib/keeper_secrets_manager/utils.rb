require 'json'
require 'base64'
require 'securerandom'
require 'time'

module KeeperSecretsManager
  module Utils
    class << self
      # Convert string to bytes
      def string_to_bytes(str)
        str.b
      end

      # Convert bytes to string
      def bytes_to_string(bytes)
        bytes.force_encoding('UTF-8')
      end

      # Pad JSON with trailing spaces to at least 384 bytes and a multiple of 16 before AES-GCM. GCM does not hide the
      # plaintext length, and the server rejects NSF (Keeper Drive) record data under 412 encrypted bytes (384 plus the
      # 12-byte nonce and the 16-byte tag). JSON parsers ignore trailing whitespace.
      def pad_aes_gcm(json)
        padded_len = [384, json.bytesize].max
        padded_len += 16 - (padded_len % 16) if (padded_len % 16).nonzero?
        json + (' ' * (padded_len - json.bytesize))
      end

      # Convert hash/object to JSON string
      def dict_to_json(obj)
        JSON.generate(obj)
      end

      # Parse JSON string to hash
      def json_to_dict(json_str)
        JSON.parse(json_str)
      rescue JSON::ParserError => e
        raise Error, "Invalid JSON: #{e.message}"
      end

      # Base64 encode
      def bytes_to_base64(bytes)
        Base64.strict_encode64(bytes)
      end

      # Base64 decode
      def base64_to_bytes(str)
        raise Error, 'base64_to_bytes: received nil' if str.nil?
        Base64.strict_decode64(str)
      rescue ArgumentError => e
        raise Error, "Invalid base64: #{e.message}"
      end

      # URL-safe base64 encode (with padding)
      def url_safe_str_to_bytes(str)
        raise Error, 'url_safe_str_to_bytes: received nil' if str.nil?
        str += '=' * (4 - str.length % 4) if str.length % 4 != 0
        Base64.urlsafe_decode64(str)
      end

      # URL-safe base64 decode (without padding)
      def bytes_to_url_safe_str(bytes)
        Base64.urlsafe_encode64(bytes).delete('=')
      end

      # Generate random bytes
      def generate_random_bytes(length)
        SecureRandom.random_bytes(length)
      end

      # Generate UID (16 random bytes)
      def generate_uid
        bytes_to_url_safe_str(generate_random_bytes(16))
      end

      # Generate UID bytes
      def generate_uid_bytes
        generate_random_bytes(16)
      end

      # Generate a cryptographically secure random password.
      #
      # A positive count sets a minimum. A negative count sets an exact count.
      # A zero count excludes the group. If all four counts are zero, use all
      # groups that contain characters. Omit a count or use nil to allow the
      # group without a minimum. The default does not guarantee a character
      # from each group.
      #
      # If all counts are zero or negative and the required characters do not
      # fill the password, treat negative counts as minimums.
      # The password can be longer than length if the counts require it.
      # Raise an error if no allowed character can fill the remaining length.
      #
      # Check the custom special character set only when the generator uses
      # it. Remove duplicate entries. Reject ASCII letters and digits, control
      # characters, Unicode default ignorable characters, and whitespace other
      # than ASCII space.
      #
      # @param length [Integer] Positive minimum password length (default: 32)
      # @param lowercase [Integer, nil] Lowercase letter count
      # @param uppercase [Integer, nil] Uppercase letter count
      # @param digits [Integer, nil] Digit count
      # @param special_characters [Integer, nil] Special character count
      # @param special_characterset [String] Custom special character set that Ruby can convert to UTF-8
      # @return [String] Generated password in UTF-8
      # @raise [ArgumentError] If an argument is invalid
      #
      # @example Generate a 32-character password
      #   password = KeeperSecretsManager::Utils.generate_password
      #
      # @example Use no digits and at least two special characters from a custom set
      #   password = KeeperSecretsManager::Utils.generate_password(
      #     length: 40,
      #     digits: 0,
      #     special_characters: 2,
      #     special_characterset: '!?'
      #   )
      #
      # @example Set and save a record password
      #   record = secrets_manager.get_secrets(['RECORD_UID']).first
      #   record.password = KeeperSecretsManager::Utils.generate_password(length: 20)
      #   secrets_manager.update_secret(record)
      def generate_password(length: 32, lowercase: nil, uppercase: nil, digits: nil, special_characters: nil,
                            special_characterset: '"!@#$%()+;<>=?[]{}^.,')
        raise ArgumentError, 'Length must be an integer' unless length.is_a?(Integer)
        raise ArgumentError, 'Length must be positive' unless length.positive?

        counts = [lowercase, uppercase, digits, special_characters]
        unless counts.all? { |count| count.nil? || count.is_a?(Integer) }
          raise ArgumentError, 'Character counts must be integers or nil'
        end
        unless special_characterset.is_a?(String)
          raise ArgumentError, 'Special character set must be a string'
        end

        required_counts = counts.map { |count| count&.abs || 0 }
        remaining = length - required_counts.sum
        all_zero = counts.all?(0)
        all_exact = counts.all? { |count| count && count <= 0 }
        fill_groups = counts.map do |count|
          all_zero || count.nil? || count.positive? || (all_exact && count.negative?)
        end

        special_count = required_counts.last
        special_chars = if special_count.positive? || (remaining.positive? && fill_groups.last)
                          password_special_chars(special_characterset)
                        else
                          []
                        end
        if special_count.positive? && special_chars.empty?
          raise ArgumentError, 'Special character set cannot be empty with a nonzero count'
        end

        groups = [
          'abcdefghijklmnopqrstuvwxyz'.chars,
          'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.chars,
          '0123456789'.chars,
          special_chars
        ]
        draws = required_counts.zip(groups)
        if remaining.positive?
          fill_chars = groups.zip(fill_groups).flat_map { |chars, allowed| allowed ? chars : [] }
          if fill_chars.empty?
            raise ArgumentError, 'No character set is available to fill the requested length'
          end

          draws << [remaining, fill_chars]
        end
        password_chars = draws.flat_map do |count, chars|
          Array.new(count) { chars[SecureRandom.random_number(chars.length)] }
        end

        # Shuffle the characters with Fisher-Yates and SecureRandom.
        (password_chars.length - 1).downto(1) do |i|
          j = SecureRandom.random_number(i + 1)
          password_chars[i], password_chars[j] = password_chars[j], password_chars[i]
        end

        password_chars.join
      end

      # Get current time in milliseconds
      def now_milliseconds
        (Time.now.to_f * 1000).to_i
      end

      # Convert string to boolean
      def strtobool(val)
        return val if val.is_a?(TrueClass) || val.is_a?(FalseClass)

        val_str = val.to_s.downcase.strip
        case val_str
        when 'true', '1', 'yes', 'y', 'on'
          true
        when 'false', '0', 'no', 'n', 'off', ''
          false
        else
          raise ArgumentError, "Invalid boolean value: #{val}"
        end
      end

      # Check if string is blank
      def blank?(str)
        str.nil? || str.strip.empty?
      end

      # Deep merge hashes
      def deep_merge(hash1, hash2)
        hash1.merge(hash2) do |_key, old_val, new_val|
          if old_val.is_a?(Hash) && new_val.is_a?(Hash)
            deep_merge(old_val, new_val)
          else
            new_val
          end
        end
      end

      # Convert camelCase to snake_case
      def camel_to_snake(str)
        str.gsub(/([A-Z]+)([A-Z][a-z])/, '\1_\2')
           .gsub(/([a-z\d])([A-Z])/, '\1_\2')
           .downcase
      end

      # Convert snake_case to camelCase
      def snake_to_camel(str, capitalize_first = false)
        str.split('_').map.with_index do |word, i|
          i == 0 && !capitalize_first ? word : word.capitalize
        end.join
      end

      # Safe integer conversion
      def to_int(val, default = nil)
        Integer(val)
      rescue ArgumentError, TypeError
        default
      end

      # URL join
      def url_join(*parts)
        parts.map { |part| part.to_s.gsub(%r{^/+|/+$}, '') }
             .reject(&:empty?)
             .join('/')
      end

      # Parse server URL from hostname
      def get_server_url(hostname, use_ssl = true)
        return nil if blank?(hostname)

        # Remove protocol if present
        hostname = hostname.sub(%r{^https?://}, '')

        # Build URL
        protocol = use_ssl ? 'https' : 'http'
        "#{protocol}://#{hostname}"
      end

      # Extract region from token or hostname
      def extract_region(token_or_hostname)
        # Check if it's a token with region prefix
        if token_or_hostname&.include?(':')
          parts = token_or_hostname.split(':')
          return parts[0].upcase if parts.length >= 2
        end

        # Check if hostname matches a known region
        hostname = token_or_hostname.to_s.downcase
        KeeperGlobals::KEEPER_SERVERS.each do |region, server|
          return region if hostname.include?(server)
        end

        # Default to US
        'US'
      end

      # Validate UID format
      def valid_uid?(uid)
        return false if blank?(uid)

        # UIDs are base64url encoded 16-byte values
        begin
          bytes = url_safe_str_to_bytes(uid)
          bytes.length == 16
        rescue StandardError
          false
        end
      end

      # Retry with exponential backoff
      def retry_with_backoff(max_attempts: 3, base_delay: 1, max_delay: 60)
        attempt = 0
        begin
          yield
        rescue StandardError => e
          attempt += 1
          raise e if attempt >= max_attempts

          delay = [base_delay * (2**(attempt - 1)), max_delay].min
          sleep(delay)
          retry
        end
      end

      private

      def password_special_chars(charset)
        utf8 = charset.encode(Encoding::UTF_8)
        # Conversion can skip the byte check when the input already uses UTF-8.
        unless utf8.valid_encoding?
          raise ArgumentError, 'Special character set contains invalid UTF-8'
        end
        if utf8.match?(/[A-Za-z0-9\p{Cc}\p{Default_Ignorable_Code_Point}]|(?! )\p{White_Space}/u)
          raise ArgumentError, 'Special character set contains a character that is not allowed'
        end

        utf8.chars.uniq
      rescue EncodingError
        raise ArgumentError, 'Special character set cannot be converted to UTF-8'
      end
    end
  end
end
