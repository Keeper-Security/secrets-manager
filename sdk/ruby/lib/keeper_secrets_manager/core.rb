require 'net/http'
require 'uri'
require 'json'
require 'logger'
require 'openssl'

module KeeperSecretsManager
  module Core
    class SecretsManager
      attr_reader :config, :hostname, :verify_ssl_certs

      NOTATION_PREFIX = 'keeper'.freeze

      # Do not remove or widen this. The default inspect prints @config (the
      # app key and private key) and @proxy_url (with its credentials).
      def inspect
        "#<#{self.class.name} hostname=#{@hostname.inspect}>"
      end
      DEFAULT_KEY_ID = '7'.freeze

      # Throttle retry. The backend throttles with HTTP 429 (or HTTP 403) and {"error":"throttled"}
      # per clientId+endpoint (100 requests / 10s window; memcached TTL 10s that resets on every
      # request, so the counter only clears after 10s of silence).
      # Per request, the 5 waits total 341s to 426.25s with no retry_after, and 880s to 1100s when
      # each reply has retry_after of 176 or more. No deadline bounds a call.
      MAX_THROTTLE_RETRIES = 5
      BASE_THROTTLE_DELAY_SEC = 11  # 1s safety margin over the backend's 10s memcached TTL
      MAX_THROTTLE_DELAY_SEC = 176  # cap on server-supplied retry_after (BASE * 2**4)

      # One request follows the server's "use a different public key" reply at most this many times.
      # A rotation needs one retry; the cap stops a configuration that cannot keep the new key id from
      # looping forever.
      MAX_KEY_ROTATION_RETRIES = 3

      # Field types that can be inflated
      INFLATE_REF_TYPES = {
        'addressRef' => ['address'],
        'cardRef' => %w[paymentCard text pinCode addressRef]
      }.freeze

      # The SDK does not write to an NSF (Keeper Drive) folder; the texts match the other SDKs.
      DRIVE_FOLDER_CREATE_REFUSED =
        'Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.'.freeze
      DRIVE_FOLDER_UPDATE_REFUSED =
        'Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.'.freeze

      def initialize(options = {})
        # Check Ruby version
        raise Error, 'KSM SDK requires Ruby 3.3 or greater' if Gem::Version.new(RUBY_VERSION) < Gem::Version.new('3.3')

        # Check AES-GCM support
        begin
          OpenSSL::Cipher.new('AES-256-GCM')
        rescue RuntimeError => e
          if e.message.include?('unsupported cipher')
            raise Error,
                  "KSM SDK requires AES-GCM support. Your Ruby/OpenSSL version (#{OpenSSL::OPENSSL_LIBRARY_VERSION}) does not support AES-256-GCM. Please upgrade to Ruby 2.7+ or use a Ruby compiled with OpenSSL 1.1.0+"
          end

          raise e
        end

        @token = nil
        @hostname = nil
        @verify_ssl_certs = options.fetch(:verify_ssl_certs, true)
        @custom_post_function = options[:custom_post_function]

        # optional custom server public key overrides (isolated deployments).
        # Precedence, highest first: these programmatic params > OTT segments > pre-existing config.
        @server_public_key_override    = options[:server_public_key]
        @server_public_key_id_override = options[:server_public_key_id]

        # Set up proxy configuration
        # Priority: explicit proxy_url parameter > HTTPS_PROXY env var > no proxy
        @proxy_url = options[:proxy_url] || ENV['HTTPS_PROXY'] || ENV['https_proxy']

        # The URL can carry user:password, and URI::InvalidURIError echoes the whole
        # string, so no error, error cause or log line below may include @proxy_url or e.message.
        if @proxy_url
          invalid_proxy_message =
            'Invalid proxy_url: must be a valid http or https URL with a host (e.g., http://proxy.example.com:8080)'
          begin
            proxy_uri = URI.parse(@proxy_url)
            raise ArgumentError, invalid_proxy_message unless proxy_uri.is_a?(URI::HTTP) && !proxy_uri.host.to_s.empty?
          rescue URI::InvalidURIError
            raise ArgumentError, invalid_proxy_message, cause: nil
          end
        end

        # Set up logging
        @logger = options[:logger] || Logger.new(STDOUT)
        @logger.level = options[:log_level] || Logger::WARN

        @logger.debug("Proxy configuration: #{proxy_uri.scheme}://#{proxy_uri.host}:#{proxy_uri.port}") if @proxy_url

        # Handle configuration
        config = options[:config]
        token = options[:token]

        # Check environment variable if no config provided
        config = Storage::InMemoryStorage.new(ENV['KSM_CONFIG']) if config.nil? && ENV['KSM_CONFIG']

        # A federated (OIDC) configuration is checked, and a one-time token refused, before anything
        # is written into the configuration.
        federated = init_oidc(config, token, options)

        # If we have config, check if it's already initialized
        if config
          @config = config
          # Check if already bound (has client ID and app key)
          if @config.get_string(ConfigKeys::KEY_CLIENT_ID) && @config.get_bytes(ConfigKeys::KEY_APP_KEY)
            @logger.debug('Using existing credentials from config')
          elsif token
            # Config exists but not bound, use token to bind
            @logger.debug('Config provided but not bound, using token to initialize')
            process_token_binding(token, options[:hostname])
          else
            @logger.warn('Config provided but no credentials found and no token provided')
          end
        elsif token
          # No config provided, create new one with token
          @logger.debug('No config provided, creating new one with token')
          process_token_binding(token, options[:hostname])
          @config ||= Storage::InMemoryStorage.new
        else
          # No config and no token
          raise Error, 'Either token or initialized config must be provided'
        end

        # programmatic custom key wins over token/config (applied once @config is set).
        # A federated configuration may be read-only, so there both are kept in memory instead (see
        # custom_server_public_key and server_public_key_id_for).
        if federated
          @oidc_key_id_override = @server_public_key_id_override&.to_s&.strip
          @oidc_key_id_override = nil if @oidc_key_id_override&.empty?
        else
          @config.save_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY, @server_public_key_override) if @server_public_key_override && !@server_public_key_override.empty?
          @config.save_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID, @server_public_key_id_override.to_s) if @server_public_key_id_override
        end

        # if the configured key id is not in the built-in table AND no custom key backs it,
        # fall back to the default (mirrors Python). A persisted custom serverPublicKey is preserved.
        current_key_id = @config.get_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID)
        custom_server_key = @config.get_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY)
        # A federated configuration may be read-only (a mounted Kubernetes Secret), so the default is
        # not written to it; server_public_key_id_for uses the default in memory.
        if current_key_id && !KeeperGlobals::KEEPER_PUBLIC_KEYS.key?(current_key_id) && (custom_server_key.nil? || custom_server_key.empty?) && !federated
          @logger.debug("Public key id #{current_key_id} unknown and no custom key present; using default #{DEFAULT_KEY_ID}")
          @config.save_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID, DEFAULT_KEY_ID)
        end

        # Override hostname if provided
        if options[:hostname]
          @hostname = options[:hostname]
          # Kept in memory only for a federated configuration, which may be read-only.
          @config.save_string(ConfigKeys::KEY_HOSTNAME, @hostname) unless federated
        else
          @hostname = @config.get_string(ConfigKeys::KEY_HOSTNAME) || KeeperGlobals::DEFAULT_SERVER
        end

      end

      # True when the client uses a federated (OIDC) configuration (authType "oauth").
      def oidc_config?
        Oidc.oidc_config?(@config)
      rescue ConfigurationError
        false
      end

      # Get secrets with optional filtering
      def get_secrets(uids = nil, full_response: false, request_links: false)
        uids = [uids] if uids.is_a?(String)

        query_options = Dto::QueryOptions.new(records: uids, folders: nil, request_links: request_links)
        get_secrets_with_options(query_options, full_response: full_response)
      end

      # Get secrets with query options
      def get_secrets_with_options(query_options = nil, full_response: false)
        records_resp = fetch_and_decrypt_secrets(query_options)

        # If just bound, fetch again
        records_resp = fetch_and_decrypt_secrets(query_options) if records_resp.just_bound

        # Log warnings
        records_resp.warnings&.each { |warning| @logger.warn(warning) }

        # Log bad records/folders
        if records_resp.errors&.any?
          records_resp.errors.each do |error|
            @logger.error("Error: #{error}")
          end
        end

        full_response ? records_resp : (records_resp.records || [])
      end

      # Get all folders. Today the get_folders endpoint does not list an NSF (Keeper Drive) folder, so this list marks
      # none as NSF. The write guards do not rely on that: delete_folder and update_folder act only on a folder that
      # has a parent. With include_nsf: true the SDK also sends one unfiltered get_secret request and adds each NSF
      # folder it returns with is_drive true. An NSF folder entry has no parent. That request downloads every record
      # the application can access, and it fails when the application holds more records than the server limit.
      def get_folders(include_nsf: false)
        folders = fetch_and_decrypt_folders
        return folders unless include_nsf

        # A UID in both lists keeps the get_secret copy, because only that copy has is_drive set.
        drive_folders = get_secrets(full_response: true).folders.select(&:is_drive).uniq(&:uid)
        folders.reject { |f| drive_folders.any? { |d| d.uid == f.uid } } + drive_folders
      end

      # Fetch and decrypt folders from dedicated endpoint
      def fetch_and_decrypt_folders
        response_dict = request_folders

        if response_dict['encryptedAppKey']
          encrypted_app_key = Utils.url_safe_str_to_bytes(response_dict['encryptedAppKey'])
          client_key = Utils.url_safe_str_to_bytes(@config.get_string(ConfigKeys::KEY_CLIENT_KEY))
          app_key = Crypto.decrypt_aes_gcm(encrypted_app_key, client_key)
          @config.save_bytes(ConfigKeys::KEY_APP_KEY, app_key)
          @config.delete(ConfigKeys::KEY_CLIENT_KEY)
          if response_dict['appOwnerPublicKey']
            app_owner_public_key_bytes = Utils.url_safe_str_to_bytes(response_dict['appOwnerPublicKey'])
            @config.save_bytes(ConfigKeys::KEY_OWNER_PUBLIC_KEY, app_owner_public_key_bytes)
          end

          # The bind reply is not the folder list. A second request finishes the bind on the
          # server, so a write right after the first get_folders call works (same as get_secrets).
          response_dict = request_folders
        end

        # Get app key for decryption
        app_key_str = @config.get_string(ConfigKeys::KEY_APP_KEY)

        # If we have app key directly (one-time token binding), use it
        if app_key_str && !app_key_str.empty?
          app_key = Utils.base64_to_bytes(app_key_str)
        else
          # Otherwise decrypt it using client key
          app_key_encrypted = Utils.base64_to_bytes(@config.get_string(ConfigKeys::KEY_ENCRYPTED_APP_KEY))
          client_key = Utils.base64_to_bytes(@config.get_string(ConfigKeys::KEY_CLIENT_KEY))
          app_key = Crypto.decrypt_aes_gcm(app_key_encrypted, client_key)
        end

        # Decrypt folders - need to handle them in order for shared folder keys
        folders = []
        response_folders = response_dict['folders'] || []

        response_folders.each do |encrypted_folder|
          folder_uid = encrypted_folder['folderUid']
          folder_parent = encrypted_folder['parent']

          # Decrypt folder key based on whether it has a parent
          use_gcm = false
          if !folder_parent || folder_parent.empty?
            # Root folder - decrypt with app key (always GCM; data stays CBC below)
            folder_key_encrypted = Utils.base64_to_bytes(encrypted_folder['folderKey'])
            folder_key = Crypto.decrypt_aes_gcm(folder_key_encrypted, app_key)
          else
            # Child folder - decrypt with parent's shared folder key
            shared_folder_key = get_shared_folder_key(folders, response_folders, folder_parent)
            unless shared_folder_key
              @logger.error("Cannot find shared folder key for parent #{folder_parent}")
              next
            end
            folder_key_encrypted = Utils.base64_to_bytes(encrypted_folder['folderKey'])
            # GCM-wrapped subfolder keys are 60 bytes (12-byte nonce + 32-byte key + 16-byte tag);
            # legacy CBC-wrapped keys are 64 bytes (16-byte IV + 48-byte padded ciphertext) - always
            # unambiguous, mirrors the dispatch already landed in the other KSM SDKs (KSM-1043/1058/1061).
            if folder_key_encrypted.bytesize == 60
              use_gcm = true
              folder_key = Crypto.decrypt_aes_gcm(folder_key_encrypted, shared_folder_key)
            else
              folder_key = Crypto.decrypt_aes_cbc(folder_key_encrypted, shared_folder_key)
            end
          end

          folder_name = ''
          folder_data = nil
          if encrypted_folder['data'] && !encrypted_folder['data'].empty?
            data_encrypted = Utils.base64_to_bytes(encrypted_folder['data'])
            root = !folder_parent || folder_parent.empty?
            if root
              data_json, use_gcm = decrypt_root_folder_data(data_encrypted, folder_key)
              unless data_json
                @logger.error("Cannot read the data of folder #{folder_uid}")
                next
              end
            else
              data_json = use_gcm ? Crypto.decrypt_aes_gcm(data_encrypted, folder_key) : Crypto.decrypt_aes_cbc(data_encrypted, folder_key)
            end
            begin
              data = JSON.parse(data_json)
              folder_name = data['name'] || ''
              folder_data = data
            rescue StandardError
              raise unless root && use_gcm
            end
          end

          # Create folder object
          folder = Dto::KeeperFolder.new(
            'folderUid' => folder_uid,
            'name' => folder_name,
            'folderKey' => folder_key,
            'parent' => folder_parent,
            'records' => [],
            'useGcm' => use_gcm,
            'data' => folder_data
          )

          folders << folder
        rescue StandardError => e
          # Log the class and UID only. JSON::ParserError#message quotes the decrypted text it failed to parse.
          # The same applies to every decrypt rescue below. Do not add e.message back.
          @logger.error("Failed to decrypt folder #{encrypted_folder['folderUid']}: #{e.class}")
        end

        folders
      end

      # Get secrets by title
      def get_secrets_by_title(title)
        records = get_secrets
        records.select { |r| r.title == title }
      end

      # Get first secret by title
      def get_secret_by_title(title)
        get_secrets_by_title(title).first
      end

      def create_secret_with_options(create_options, record_data, folders: nil)
        raise ArgumentError, 'folder_uid is required to create a record' unless create_options&.folder_uid

        folders ||= get_folders

        folder = folders.find { |f| f.uid == create_options.folder_uid }
        # An NSF record is wrapped with the key of the folder that holds it, the subfolder when one is given.
        # A classic subfolder record stays wrapped with the shared folder key.
        subfolder_uid = create_options.subfolder_uid.to_s
        if folder&.is_drive && !subfolder_uid.empty?
          folder = folders.find { |f| f.uid == subfolder_uid && f.is_drive } || find_drive_folder(create_options)
        end
        folder ||= find_drive_folder(create_options)
        raise Error, "Folder #{create_options.folder_uid} not found or not accessible" unless folder

        folder_key = folder.folder_key
        raise Error, "Unable to create record - folder key for #{create_options.folder_uid} is missing" unless folder_key

        record_uid = Utils.generate_uid
        record_key = Crypto.generate_encryption_key_bytes

        record = record_data.is_a?(Dto::KeeperRecord) ? record_data.to_h : record_data

        record_json = Utils.dict_to_json(record)
        record_json = Utils.pad_aes_gcm(record_json) if folder.is_drive
        encrypted_data = Crypto.encrypt_aes_gcm(record_json, record_key)

        payload_builder = folder.is_drive ? :prepare_drive_create_payload : :prepare_create_payload
        payload = send(
          payload_builder,
          record_uid:    record_uid,
          record_key:    record_key,
          folder_uid:    create_options.folder_uid,
          folder_key:    folder_key,
          data:          encrypted_data,
          subfolder_uid: create_options.subfolder_uid
        )

        post_query('create_secret', payload)
        record_uid
      end

      # get_folders does not list an NSF (Keeper Drive) folder today, so a target that it does not list gets one get_secret
      # lookup. The server lists an NSF folder only when the folder filter names it. A custom post function, such as
      # a cache, gets the unfiltered request, as get_secrets sends it. The folder that holds the record decides the
      # payload and the key: the subfolder when one is given, else the folder.
      def find_drive_folder(create_options)
        uids = [create_options.folder_uid, create_options.subfolder_uid].compact.reject(&:empty?)
        response = get_secrets_with_options(Dto::QueryOptions.new(folders: @custom_post_function ? nil : uids),
                                            full_response: true)
        target_uid = uids.last
        response.folders.find { |f| f.is_drive && f.uid == target_uid }
      end

      def create_secret(record_data, options = nil)
        create_options = if options.is_a?(Dto::CreateOptions)
                           options
                         elsif options.is_a?(String)
                           Dto::CreateOptions.new(folder_uid: options)
                         else
                           Dto::CreateOptions.new
                         end
        create_secret_with_options(create_options, record_data)
      end

      # Update a record. Set a transaction type to stage the update.
      def update_secret_with_options(record, update_options = nil)
        # Handle both record object and hash
        if record.is_a?(Dto::KeeperRecord)
          record_uid = record.uid
          record_data = record.to_h
          record_key = record.record_key
          revision = record.revision
        else
          record_uid = record['uid'] || record[:uid]
          record_key = record['record_key'] || record[:record_key]
          revision = record['revision'] || record[:revision]
          record_data = hash_record_data(record)
        end

        raise ArgumentError, 'Record UID is required' unless record_uid

        revision = update_revision(revision, record_uid)

        # Send the revision of the given record, not the current revision on the server.
        # The backend refuses an old revision ("out of sync"). An update from an old copy
        # then cannot replace newer changes. Read the record again only when the given
        # record has no record key or no revision (nil or 0). If it has no revision, send
        # the current revision, as earlier versions did.
        no_revision = revision.nil? || revision.zero?
        if record_key.nil? || no_revision
          existing = get_secrets([record_uid]).first
          raise RecordNotFoundError, "Record #{record_uid} not found" unless existing

          record_key ||= existing.record_key
          raise Error, "Record key not available for #{record_uid}" unless record_key

          revision = existing.revision if no_revision
        end

        # Prepare payload (handles UpdateOptions internally)
        payload = prepare_update_payload(
          record_uid: record_uid,
          record_data: record_data,
          record_key: record_key,
          revision: revision,
          update_options: update_options
        )

        # post_query raises an error when the backend refuses the update
        post_query('update_secret', payload)
      end

      # Update a record. The server applies the update immediately.
      # To stage an update, call save or update_secret_with_options with a
      # transaction type. Then call complete_transaction.
      def update_secret(record)
        update_secret_with_options(record)

        if record.is_a?(Dto::KeeperRecord)
          updated_record = get_secrets([record.uid]).first
          # Copy the new revision only if the server copy has the data of this update.
          # Compare the JSON data, not the Ruby objects.
          # For example, JSON turns symbol keys into strings.
          # If another client changed the record after this update, keep the old revision.
          # The next update from this object then gets "out of sync".
          sent = JSON.parse(Utils.dict_to_json(record.to_h))
          stored = updated_record.data['data'] if updated_record && updated_record.data.is_a?(Hash)
          if updated_record && stored == sent
            record.revision = updated_record.revision
            @logger&.debug("update_secret: updated local revision to #{record.revision}")
          else
            @logger&.debug("update_secret: kept local revision #{record.revision}")
          end
        end

        true
      end

      def save_with_options(record, update_options = nil)
        if record.is_a?(Dto::KeeperRecord)
          record_uid  = record.uid
          record_data = record.to_h
          record_key  = record.record_key
          revision    = record.revision
        else
          record_uid  = record['uid'] || record[:uid]
          record_data = hash_record_data(record)
          record_key  = record['record_key'] || record[:record_key]
          revision    = record['revision']   || record[:revision]
        end

        raise ArgumentError, 'Record UID is required' unless record_uid

        revision = update_revision(revision, record_uid)
        raise Error, "Record key not available for #{record_uid} - record must be obtained via get_secrets" unless record_key

        # save does not read the record, so a hash must carry the revision from get_secrets.
        if !record.is_a?(Dto::KeeperRecord) && (revision.nil? || revision.zero?)
          raise ArgumentError, "Record #{record_uid} needs a revision. Read the record with get_secrets first."
        end

        payload = prepare_update_payload(
          record_uid:     record_uid,
          record_data:    record_data,
          record_key:     record_key,
          revision:       revision,
          update_options: update_options
        )

        post_query('update_secret', payload)
        true
      end

      def save(record, transaction_type: nil, links_to_remove: nil)
        update_options = Dto::UpdateOptions.new(transaction_type: transaction_type, links_to_remove: links_to_remove)
        save_with_options(record, update_options)
      end

      # Finalize or roll back a staged update. Call this after save or
      # update_secret_with_options with a transaction type.
      def complete_transaction(record_uid, rollback: false)
        @logger.debug("Completing transaction for record #{record_uid}, rollback: #{rollback}")

        # Prepare payload
        payload = prepare_complete_transaction_payload(record_uid)

        # Route to different endpoints based on rollback parameter
        endpoint = rollback ? 'rollback_secret_update' : 'finalize_secret_update'

        # Send request
        post_query(endpoint, payload)

        true
      end

      # Delete secrets
      def delete_secret(record_uids)
        record_uids = [record_uids] if record_uids.is_a?(String)

        payload = prepare_delete_payload(record_uids)
        response = post_query('delete_secret', payload)

        result = JSON.parse(response)
        records = result['records'] || []
        records.each do |r|
          next if r['responseCode'] == 'ok'
          @logger.error("Failed to delete record #{r['recordUid']}: #{r['responseCode']} #{r['errorMessage']}")
        end
        records
      end

      def get_inflate_ref_types(field_type)
        INFLATE_REF_TYPES.fetch(field_type, [])
      end

      def inflate_field_value(uids, replace_fields)
        records = get_secrets(uids)
        lookup  = records.each_with_object({}) { |r, h| h[r.uid] = r }

        uids.filter_map do |uid|
          record    = lookup[uid]
          next nil unless record

          new_value = nil
          replace_fields.each do |field_type|
            field = record.get_field(field_type)
            next unless field

            raw_values = field['value'] || []
            next if raw_values.empty?

            real_value = raw_values.first

            if INFLATE_REF_TYPES.key?(field_type)
              inflated   = inflate_field_value([real_value], INFLATE_REF_TYPES[field_type])
              real_value = inflated.first unless inflated.empty?
            end

            label = field['label'] || field_type
            if new_value.nil?
              new_value = real_value
            elsif new_value.is_a?(Hash) && real_value.is_a?(Hash)
              new_value[label] = real_value
            else
              new_value = { label => new_value, field_type => real_value }
            end
          end

          new_value
        end
      end

      # Get notation value
      def get_notation(notation_uri)
        parser = Notation::Parser.new(self)
        parser.parse(notation_uri)
      end

      def get_notation_results(notation_uri)
        Notation::Parser.new(self).get_notation_results(notation_uri)
      end

      # Like get_notation_results but never raises; logs errors and returns [].
      def try_get_notation_results(notation_uri)
        get_notation_results(notation_uri)
      rescue NotationError, RecordNotFoundError, StandardError => e
        @logger.error("try_get_notation_results failed for '#{notation_uri}': #{e.message}")
        []
      end

      # Get notation value without raising exceptions (convenience method)
      # Returns empty array if notation is invalid or record not found
      def try_get_notation(notation_uri)
        parser = Notation::Parser.new(self)
        Array(parser.parse(notation_uri))
      rescue NotationError, RecordNotFoundError, StandardError => e
        @logger.debug("try_get_notation failed for '#{notation_uri}': #{e.message}")
        []
      end

      # Create folder. Only get_folders(include_nsf: true) lists an NSF folder, so pass that result as
      # folders: to get the NSF refusal; any other list reports an NSF parent as not found. Both send no request.
      def create_folder(folder_name, parent_uid: nil, folders: nil)
        raise ArgumentError, 'parent_uid is required to create a folder' unless parent_uid

        # Get folders to find parent's shared folder key
        folders ||= get_folders

        # Find parent folder
        parent_folder = folders.find { |f| f.uid == parent_uid }
        raise Error, "Parent folder #{parent_uid} not found" unless parent_folder
        raise Error, DRIVE_FOLDER_CREATE_REFUSED if parent_folder.is_drive

        # Determine if parent is a shared folder root (no parent_uid)
        is_shared_root = parent_folder.parent_uid.nil? || parent_folder.parent_uid.empty?

        # Find the shared folder root by traversing up the hierarchy
        if is_shared_root
          # Parent is the shared root, so new folder is at root level
          shared_folder_uid = parent_uid
          actual_parent_uid = nil  # nil for root-level folders
        else
          # Parent is a subfolder, traverse up to find shared root
          shared_folder_uid = parent_uid
          current_folder = parent_folder

          while current_folder.parent_uid && !current_folder.parent_uid.empty?
            parent = folders.find { |f| f.uid == current_folder.parent_uid }
            break unless parent

            shared_folder_uid = current_folder.parent_uid
            current_folder = parent
          end

          actual_parent_uid = parent_uid  # Subfolder creation
        end

        # Get shared folder's key (the root folder's key)
        shared_folder = folders.find { |f| f.uid == shared_folder_uid }
        raise Error, "Shared folder #{shared_folder_uid} not found" unless shared_folder

        shared_folder_key = shared_folder.folder_key
        raise Error, "Shared folder key missing for #{shared_folder_uid}" unless shared_folder_key

        # Generate new folder UID and key
        folder_uid = Utils.generate_uid
        folder_key = Crypto.generate_encryption_key_bytes

        # Prepare folder data
        folder_data = {
          'name' => folder_name
        }

        # Classic subfolders stay AES-CBC (key wrap and data) until the CBC sunset. Do not switch
        # this to AES-GCM: Ruby 17.x, Python and Commander cannot read a classic subfolder whose
        # key is GCM-wrapped, so the folder disappears from their listings.
        encrypted_data = Crypto.encrypt_aes_cbc(
          Utils.dict_to_json(folder_data),
          folder_key
        )

        encrypted_folder_key = Crypto.encrypt_aes_cbc(folder_key, shared_folder_key)

        # Prepare payload
        payload = prepare_create_folder_payload(
          folder_uid: folder_uid,
          shared_folder_uid: shared_folder_uid,
          encrypted_folder_key: encrypted_folder_key,
          data: encrypted_data,
          parent_uid: actual_parent_uid  # nil for root, subfolder UID for nested
        )

        post_query('create_folder', payload)
        folder_uid
      end

      # Update folder. Pass get_folders(include_nsf: true) as folders: to get the NSF refusal; any other list
      # reports an NSF folder as not found. Both send no request. The refusal stays before the refresh below.
      def update_folder(folder_uid, folder_name, folders: nil)
        folders ||= get_folders
        folder = folders.find { |f| f.uid == folder_uid }
        raise Error, "Folder #{folder_uid} not found" unless folder
        raise Error, DRIVE_FOLDER_UPDATE_REFUSED if folder.is_drive
        # A folder without a parent is a shared folder or an NSF folder that the listing did not mark. The SDK
        # renames subfolders only, and does not trust the listing to leave out an NSF folder.
        raise Error, "Folder #{folder_uid} is not a subfolder of a shared folder" if folder.parent_uid.to_s.empty?

        folder = find_folder_for_update(folder_uid) unless folder.folder_key && folder.data.is_a?(Hash)

        # update_folder replaces the whole encrypted blob on the vault, so every other field
        # (color, unknown fields) must travel with the new name. Do not build this from the name alone.
        folder_data = folder.data.merge('name' => folder_name)

        # Use the same cipher the folder was created with (KSM-1062)
        encrypted_data = if folder.use_gcm
                           Crypto.encrypt_aes_gcm(Utils.dict_to_json(folder_data), folder.folder_key)
                         else
                           Crypto.encrypt_aes_cbc(Utils.dict_to_json(folder_data), folder.folder_key)
                         end

        payload = prepare_update_folder_payload(
          folder_uid: folder_uid,
          data: encrypted_data
        )

        post_query('update_folder', payload)
        true
      end

      # Reads the folder for a rename. When its data is missing, reads the vault once more before
      # giving up, so a rename never sends a name alone. Errors name the UID only.
      def find_folder_for_update(folder_uid)
        2.times do
          folder = get_folders.find { |f| f.uid == folder_uid }
          raise Error, "Folder #{folder_uid} not found" unless folder
          raise Error, "Folder key missing for #{folder_uid}" unless folder.folder_key
          return folder if folder.data.is_a?(Hash)
        end
        raise Error, "Folder data missing for #{folder_uid}"
      end
      private :find_folder_for_update

      # Delete folders. The SDK sends only a UID that get_folders lists as a subfolder (it has a parent), once.
      # A listed folder without a parent gets a local access_denied item: it is a shared folder, or an NSF folder
      # that the server listed, and a delete of an NSF folder trashes its subtree for every member. Any other UID
      # gets a local doesnt_exist item. Server results are matched by folderUid.
      def delete_folder(folder_uids, force: false)
        folder_uids = [folder_uids] if folder_uids.is_a?(String)
        parents = folder_uids.empty? ? {} : get_folders.to_h { |f| [f.uid, f.parent_uid.to_s] }
        sendable = folder_uids.uniq.reject { |uid| parents.fetch(uid, '').empty? }

        server_items = sendable.empty? && !folder_uids.empty? ? [] : post_delete_folder(sendable, force)
        server_by_uid = server_items.to_h { |item| [item['folderUid'], item] }
        results = folder_uids.map do |uid|
          next server_by_uid[uid] if sendable.include?(uid) && server_by_uid[uid]

          local_delete_item(uid, parents.key?(uid))
        end
        results.each do |f|
          next if f['responseCode'] == 'ok'

          @logger.error("Failed to delete folder #{f['folderUid']}: #{f['responseCode']} #{f['errorMessage']}")
        end
        results
      end

      # The result for a UID that delete_folder does not send. The text names the UID only.
      def local_delete_item(uid, listed)
        if listed
          { 'folderUid' => uid, 'responseCode' => 'access_denied',
            'errorMessage' => "Folder [#{uid}] is not a subfolder of a shared folder, so the SDK sends no delete " \
                              'request for it' }
        else
          { 'folderUid' => uid, 'responseCode' => 'doesnt_exist',
            'errorMessage' => "Folder [#{uid}] is either not associated with this device, has already been " \
                              "deleted, or doesn't exist" }
        end
      end
      private :local_delete_item

      # Get folder hierarchy manager
      def folder_manager
        folders = get_folders
        FolderManager.new(folders)
      end

      # Get folder path (convenience method)
      def get_folder_path(folder_uid)
        folder_manager.get_folder_path(folder_uid)
      end

      # Find folder by name (convenience method)
      def find_folder_by_name(name, parent_uid: nil)
        folder_manager.find_folder_by_name(name, parent_uid: parent_uid)
      end

      # Upload file
      def upload_file(owner_record_uid, file_data, file_name, file_title = nil)
        file_title ||= file_name

        # Fetch the owner record (decrypted) to get current state
        owner_records = get_secrets([owner_record_uid])
        raise Error, "Owner record #{owner_record_uid} not found" if owner_records.empty?

        owner_record = owner_records.first
        owner_revision = owner_record.revision

        # Get owner record data as hash for manipulation
        owner_record_data = owner_record.to_h

        # Get the record_key (stored during decryption)
        owner_record_key = owner_record.record_key
        raise Error, "Record key not available for owner record #{owner_record_uid}" unless owner_record_key

        # Get owner record's public key from storage (app owner public key)
        owner_public_key = @config.get_string(ConfigKeys::KEY_OWNER_PUBLIC_KEY)
        raise Error, "Owner public key not found in config - application may need re-binding" unless owner_public_key

        owner_public_key_bytes = Utils.url_safe_str_to_bytes(owner_public_key)

        # Generate file record UID and key
        file_uid = Utils.generate_uid
        file_key = Crypto.generate_encryption_key_bytes

        # Encrypt file data with file key
        encrypted_file = Crypto.encrypt_aes_gcm(file_data, file_key)

        # Create file record metadata
        file_record = {
          'name' => file_name,
          'size' => file_data.bytesize,
          'title' => file_title,
          'lastModified' => (Time.now.to_f * 1000).to_i,
          'type' => 'application/octet-stream'
        }

        # Encrypt file record metadata with file key
        file_record_json = Utils.dict_to_json(file_record)
        file_record_bytes = file_record_json.bytes
        encrypted_file_record = Crypto.encrypt_aes_gcm(file_record_bytes.pack('C*'), file_key)

        # Encrypt file record key with owner's public key (ECIES)
        encrypted_file_record_key = Crypto.encrypt_ec(file_key, owner_public_key_bytes)

        # Encrypt file record key with owner record key (for linkKey)
        encrypted_link_key = Crypto.encrypt_aes_gcm(file_key, owner_record_key)

        # Add fileRef to owner record's fields
        fields = owner_record_data['fields'] || []

        file_ref_field = fields.find { |f| f['type'] == 'fileRef' }
        if file_ref_field
          file_ref_field['value'] ||= []
          file_ref_field['value'] << file_uid
        else
          fields << { 'type' => 'fileRef', 'value' => [file_uid] }
        end

        # Update owner record data
        owner_record_data['fields'] = fields
        owner_record_json = Utils.dict_to_json(owner_record_data)
        owner_record_bytes = owner_record_json.bytes.pack('C*')

        # Encrypt updated owner record with its record key
        encrypted_owner_record_data = Crypto.encrypt_aes_gcm(owner_record_bytes, owner_record_key)

        # Prepare payload
        payload = prepare_file_upload_payload(
          file_record_uid: file_uid,
          file_record_key: encrypted_file_record_key,
          file_record_data: encrypted_file_record,
          owner_record_uid: owner_record_uid,
          owner_record_data: encrypted_owner_record_data,
          owner_record_revision: owner_revision,
          link_key: encrypted_link_key,
          file_size: encrypted_file.bytesize
        )

        # Get upload URL
        response = post_query('add_file', payload)
        upload_result = JSON.parse(response)

        # Upload file
        upload_file_function(
          upload_result['url'],
          upload_result['parameters'],
          encrypted_file
        )

        file_uid
      end

      # Upload file from disk path (convenience method)
      # Reads file from disk and uploads to specified record
      def upload_file_from_path(owner_record_uid, file_path, file_title: nil)
        raise ArgumentError, "File not found: #{file_path}" unless File.exist?(file_path)
        raise ArgumentError, "Path is a directory: #{file_path}" if File.directory?(file_path)

        # Read file data
        file_data = File.binread(file_path)

        # Extract filename from path
        file_name = File.basename(file_path)

        # Use file_title if provided, otherwise use filename
        file_title ||= file_name

        @logger.debug("Uploading file from path: #{file_path} (#{file_data.bytesize} bytes)")

        # Delegate to existing upload_file method
        upload_file(owner_record_uid, file_data, file_name, file_title)
      end

      # Download file from record's file data
      def download_file(file_data)
        # Extract file metadata (already decrypted)
        file_uid = file_data['fileUid']
        file_url = file_data['url']
        file_name = file_data['name'] || file_data['title'] || 'unnamed'

        raise Error, "No download URL available for file #{file_uid}" unless file_url

        # The file key should already be decrypted (base64 encoded)
        file_key = Utils.base64_to_bytes(file_data['fileKey'])

        # Download the encrypted file content
        encrypted_content = download_encrypted_file(file_url)

        # Decrypt the file content with the file key
        decrypted_content = Crypto.decrypt_aes_gcm(encrypted_content, file_key)

        # Return file info and data
        {
          'name' => file_name,
          'title' => file_data['title'] || file_name,
          'type' => file_data['type'],
          'size' => file_data['size'] || decrypted_content.bytesize,
          'data' => decrypted_content
        }
      end

      # Return decrypted file bytes. Pass the owner record UID to limit the lookup.
      def get_file_data(file_uid, record_uid: nil)
        raise ArgumentError, 'File UID is required' unless file_uid.is_a?(String) && !file_uid.empty?
        if !record_uid.nil? && (!record_uid.is_a?(String) || record_uid.empty?)
          raise ArgumentError, 'Record UID must be a non-empty String'
        end

        get_secrets(record_uid).each do |record|
          next if record_uid && record.uid != record_uid

          file = record.files.find { |entry| entry['fileUid'] == file_uid }
          return download_file(file)['data'] if file
        end

        raise Error, "File not found: #{file_uid}"
      end

      # Download file thumbnail
      def download_thumbnail(file_data)
        if file_data.is_a?(Dto::KeeperFile)
          file_uid      = file_data.uid
          thumbnail_url = file_data.thumbnail_url
          file_key_str  = file_data.file_key
        else
          file_uid      = file_data['fileUid'] || file_data['uid']
          thumbnail_url = file_data['thumbnailUrl'] || file_data['thumbnail_url']
          file_key_str  = file_data['fileKey'] || file_data['file_key']
        end

        raise ArgumentError, 'File UID is required' unless file_uid
        raise Error, "No thumbnail URL available for file #{file_uid}" unless thumbnail_url
        raise Error, "File key not available for #{file_uid}" unless file_key_str

        file_key = Utils.base64_to_bytes(file_key_str)
        encrypted_content = download_encrypted_file(thumbnail_url)
        decrypted_content = Crypto.decrypt_aes_gcm(encrypted_content, file_key)

        {
          'file_uid' => file_uid,
          'data' => decrypted_content,
          'size' => decrypted_content.bytesize
        }
      end

      # Download encrypted file from URL
      def download_encrypted_file(url)
        uri = URI(url)

        @logger.debug("Downloading file from #{uri.scheme}://#{uri.host}#{uri.path}")

        request = Net::HTTP::Get.new(uri)

        http = create_http_client(uri)
        configure_http_ssl(http)

        response = http.request(request)

        @logger.debug("Download response status: #{response.code}")

        if response.code == '200'
          response.body
        else
          raise Error, "Failed to download file: #{response.code} #{response.message}"
        end
      end

      private

      # Checks a federated (OIDC) configuration and keeps the token options. Returns true for a
      # federated configuration. It runs before the one-time token and key generation paths, so a
      # federated configuration never binds, never gets a key pair and never sends publicKey.
      def init_oidc(config, token, options)
        @oidc_mutex = Mutex.new # guards @unsaved_key_id and @unsaved_key_id_warned
        @unsaved_key_id = nil
        @unsaved_key_id_warned = false
        provider = options[:oidc_token_provider]
        fixed = options[:oidc_token]
        provider_supplied = options.key?(:oidc_token_provider)
        fixed_supplied = options.key?(:oidc_token)
        has_option = provider_supplied || fixed_supplied

        unless Oidc.oidc_config?(config)
          if has_option
            @logger.warn('An OIDC token option is set, but the configuration is not a federated ' \
                         "(authType 'oauth') configuration. The SDK ignores the token and signs requests.")
          end
          return false
        end

        unless token.nil? || token.to_s.strip.empty?
          raise ConfigurationError, "A one-time access token cannot be used with a federated (authType 'oauth') configuration"
        end
        if provider_supplied && fixed_supplied
          raise ConfigurationError, 'Pass the oidc_token option or the oidc_token_provider option, not both'
        end
        raise ConfigurationError, 'The oidc_token_provider option must respond to call' if provider_supplied && !provider.respond_to?(:call)
        raise ConfigurationError, 'The oidc_token option must be a String' if fixed_supplied && !fixed.is_a?(String)

        Oidc.validate_config!(config)
        @oidc_token_provider = provider
        @oidc_token = fixed
        owner_key = config.get_string(ConfigKeys::KEY_OWNER_PUBLIC_KEY)
        @logger.warn("WARNING: #{Oidc::OWNER_KEY_WARNING}") if owner_key.nil? || owner_key.strip.empty?
        true
      end

      # The server public key id for the next request. For a federated configuration, a rotated id that
      # could not be saved wins while the stored id is still the one that the failed save left, and a
      # missing or unknown stored id means the default, in memory. Other configurations behave as before.
      def server_public_key_id_for(config, federated)
        stored = config.get_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID)
        return stored || DEFAULT_KEY_ID unless federated

        stored = stored.to_s.strip
        unsaved, id_override = @oidc_mutex.synchronize { [@unsaved_key_id, @oidc_key_id_override] }
        return unsaved[:rotated] if unsaved && unsaved[:stored] == stored

        # A server_public_key_id option is kept in memory and wins over the stored id until the
        # server rotates the key.
        stored = id_override if id_override
        custom_key = custom_server_public_key(config, true)
        return stored if custom_key && !custom_key.empty? && !stored.empty?
        return DEFAULT_KEY_ID if stored.empty? || !KeeperGlobals::KEEPER_PUBLIC_KEYS.key?(stored)

        stored
      end

      # Saves a rotated server public key id. A federated configuration that can't save it (a read-only
      # file or environment storage) keeps the id in memory and logs one warning. The warning has no
      # error text, because that text can hold the configuration's path.
      def save_rotated_key_id(config, key_id, federated)
        # The rotation replaces a server_public_key_id option kept in memory.
        @oidc_mutex.synchronize { @oidc_key_id_override = nil } if federated
        config.save_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID, key_id)
        @oidc_mutex.synchronize { @unsaved_key_id = nil } if federated
      rescue StandardError => e
        raise unless federated

        # The id that the failed save left in the storage. A failed read must not hide the save error.
        stored = begin
          config.get_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID).to_s.strip
        rescue StandardError
          raise e
        end
        warn =@oidc_mutex.synchronize do
          @unsaved_key_id = { stored: stored, rotated: key_id }
          first = !@unsaved_key_id_warned
          @unsaved_key_id_warned = true
          first
        end
        @logger.warn('WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.') if warn
      end

      # The custom (IL5) server public key: for a federated configuration the server_public_key option,
      # kept in memory, wins over the stored key. Other configurations read the stored key, as before.
      def custom_server_public_key(config, federated)
        if federated && @server_public_key_override && !@server_public_key_override.to_s.empty?
          return @server_public_key_override.to_s
        end

        config&.get_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY)
      end

      # Process token binding
      def process_token_binding(token, hostname = nil)
        # Parse token
        token = token.strip
        # -1 keeps trailing empties so "IL5:key:20:" yields 4 parts and the empty serverPublicKey
        # segment is rejected, instead of default split() dropping it and looking like 3 parts.
        token_parts = token.split(':', -1)

        il5_key_id = nil
        il5_server_public_key = nil

        # Modern format: REGION:BASE64_TOKEN
        if token_parts.length >= 2
          region = token_parts[0].upcase
          @hostname = KeeperGlobals::KEEPER_SERVERS[region] || KeeperGlobals::DEFAULT_SERVER

          if region == 'IL5' && token_parts.length > 2
            # IL5 dynamic-key OTT: IL5:clientKey:serverPublicKeyId:serverPublicKey
            unless token_parts.length == 4
              raise Error, 'Malformed IL5 one-time token: expected exactly 4 colon-separated ' \
                           "segments 'IL5:clientKey:keyId:serverPublicKey', got #{token_parts.length}"
            end
            il5_key_id = token_parts[2]
            il5_server_public_key = token_parts[3]
            if il5_key_id.to_s.empty? || il5_server_public_key.to_s.empty?
              raise Error, 'Malformed IL5 one-time token: keyId and serverPublicKey segments must be non-empty'
            end
            begin
              Utils.url_safe_str_to_bytes(il5_server_public_key)
            rescue StandardError
              raise Error, 'Malformed IL5 one-time token: serverPublicKey segment is not valid url-safe base64'
            end
            @token = token_parts[1]
          else
            @token = token_parts[1..].join(':')
          end
        else
          # Legacy format
          @token = token
          @hostname = hostname || KeeperGlobals::DEFAULT_SERVER
        end

        # Precedence: programmatic override > OTT segment.
        effective_key_id     = @server_public_key_id_override || il5_key_id
        effective_public_key = @server_public_key_override    || il5_server_public_key

        # Bind the one-time token
        bound_config = bind_one_time_token(@token, @hostname, effective_key_id, effective_public_key)

        # Merge bound config into existing config if present
        if @config
          # Copy all values from bound config to existing config
          bound_data = bound_config.instance_variable_get(:@data)
          bound_data&.each do |key, value|
            if value.is_a?(String)
              @config.save_string(key, value)
            else
              @config.save_bytes(key, value)
            end
          end
        else
          @config = bound_config
        end
      end

      # Bind one-time token
      def bind_one_time_token(token, hostname, key_id = nil, server_public_key = nil)
        storage = Storage::InMemoryStorage.new

        # Generate EC key pair
        keys = Crypto.generate_ecc_keys

        # Convert token to bytes and create client ID hash
        token_bytes = Utils.url_safe_str_to_bytes(token)
        client_id_hash = OpenSSL::HMAC.digest(
          'SHA512',
          token_bytes,
          'KEEPER_SECRETS_MANAGER_CLIENT_ID'
        )
        client_id = Utils.bytes_to_base64(client_id_hash)

        # Store configuration
        storage.save_string(ConfigKeys::KEY_HOSTNAME, hostname)
        storage.save_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID, (key_id || DEFAULT_KEY_ID).to_s)
        # persist the dynamic (IL5) server public key so it is used for binding AND all
        # later requests, and survives restart via the saved config.
        storage.save_string(ConfigKeys::KEY_SERVER_PUBLIC_KEY, server_public_key) if server_public_key && !server_public_key.empty?
        storage.save_string(ConfigKeys::KEY_CLIENT_KEY, token)
        storage.save_bytes(ConfigKeys::KEY_PRIVATE_KEY, keys[:private_key_bytes])
        storage.save_string(ConfigKeys::KEY_CLIENT_ID, client_id)

        # Prepare binding payload
        payload = Dto::GetPayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = client_id
        payload.public_key = keys[:public_key_str]

        # Send binding request
        response = post_query('get_secret', payload, storage)
        response_dict = JSON.parse(response)

        # Process binding response
        if response_dict['encryptedAppKey']
          # Decrypt app key
          encrypted_app_key = Utils.url_safe_str_to_bytes(response_dict['encryptedAppKey'])
          client_key_bytes = Utils.url_safe_str_to_bytes(token)

          app_key = Crypto.decrypt_aes_gcm(encrypted_app_key, client_key_bytes)
          storage.save_bytes(ConfigKeys::KEY_APP_KEY, app_key)

          # Store app owner public key if present
          if response_dict['appOwnerPublicKey']
            owner_key = Utils.url_safe_str_to_bytes(response_dict['appOwnerPublicKey'])
            storage.save_bytes(ConfigKeys::KEY_OWNER_PUBLIC_KEY, owner_key)
          end

          # Clean up client key after successful binding
          storage.delete(ConfigKeys::KEY_CLIENT_KEY)
        else
          raise Error, 'Failed to bind one-time token - no encrypted app key in response'
        end

        storage
      end

      # Fetch and decrypt secrets
      def fetch_and_decrypt_secrets(query_options = nil)
        payload = prepare_get_payload(query_options)

        response = post_query('get_secret', payload)
        response_dict = JSON.parse(response)

        # Decrypt app key if present (during token binding)
        if response_dict['encryptedAppKey']
          encrypted_app_key = Utils.url_safe_str_to_bytes(response_dict['encryptedAppKey'])
          client_key = Utils.url_safe_str_to_bytes(@config.get_string(ConfigKeys::KEY_CLIENT_KEY))

          # Decrypt app key using AES with client key (the original token)
          app_key = Crypto.decrypt_aes_gcm(encrypted_app_key, client_key)
          @config.save_bytes(ConfigKeys::KEY_APP_KEY, app_key)

          # Clean up client key after successful binding
          @config.delete(ConfigKeys::KEY_CLIENT_KEY)

          # Store app owner public key if present
          if response_dict['appOwnerPublicKey']
            owner_key = Utils.url_safe_str_to_bytes(response_dict['appOwnerPublicKey'])
            @config.save_bytes(ConfigKeys::KEY_OWNER_PUBLIC_KEY, owner_key)
          end

          # Set just bound flag
          just_bound = true
        else
          just_bound = false
        end

        # Get app key
        app_key = @config.get_bytes(ConfigKeys::KEY_APP_KEY)
        raise Error, 'No app key available' unless app_key

        # Decrypt records
        records = []
        if response_dict['records']
          response_dict['records'].each do |encrypted_record|
            record = decrypt_record(encrypted_record, app_key)
            records << record
          rescue StandardError => e
            @logger.error("Failed to decrypt record #{encrypted_record['recordUid']}: #{e.class}")
          end
        end

        # Decrypt folders - need to handle them in order for shared folder keys
        folders = []
        response_folders = response_dict['folders'] || []

        # First pass - decrypt folders in order
        response_folders.each do |encrypted_folder|
          folder = decrypt_folder(encrypted_folder, app_key, folders, response_folders)
          if folder
            folders << folder
            # Add folder's records to the main records list
            records.concat(folder.records) if folder.records && !folder.records.empty?
          end
        rescue StandardError => e
          @logger.error("Failed to decrypt folder #{encrypted_folder['folderUid']}: #{e.class}")
        end

        mark_drive_entries(response_folders, folders)

        # Build response
        response = Dto::SecretsManagerResponse.new(
          records: records,
          folders: folders,
          warnings: response_dict['warnings']
        )

        response.just_bound = just_bound if response.respond_to?(:just_bound=)
        response
      end

      # Only an NSF (Keeper Drive) folder entry has "data", also when the SDK cannot decrypt it, so the mark
      # comes from the raw entry. A legacy shared folder entry has data null. The records of a folder are the same
      # objects as the ones in the response record list, so marking them here marks both.
      def mark_drive_entries(response_folders, folders)
        drive_uids = response_folders.select { |f| f['data'] && !f['data'].empty? }.map { |f| f['folderUid'] }
        folders.each do |folder|
          next unless drive_uids.include?(folder.uid)

          folder.is_drive = true
          folder.records.each { |r| r.is_drive = true }
        end
      end

      # Decrypt record
      def decrypt_record(encrypted_record, app_key)
        record_uid = encrypted_record['recordUid']
        record_key_encrypted = Utils.base64_to_bytes(encrypted_record['recordKey'])
        data_encrypted = Utils.base64_to_bytes(encrypted_record['data'])

        # Decrypt record key
        record_key = Crypto.decrypt_aes_gcm(record_key_encrypted, app_key)

        # Decrypt data
        data_json = Crypto.decrypt_aes_gcm(data_encrypted, record_key)
        data = JSON.parse(data_json)

        # Decrypt files if present
        decrypted_files = []
        if encrypted_record['files']
          encrypted_record['files'].each do |file|
            # Decrypt file key with record key
            file_key_encrypted = Utils.base64_to_bytes(file['fileKey'])
            file_key = Crypto.decrypt_aes_gcm(file_key_encrypted, record_key)

            # Decrypt file metadata with file key
            if file['data']
              file_data_encrypted = Utils.base64_to_bytes(file['data'])
              file_metadata_json = Crypto.decrypt_aes_gcm(file_data_encrypted, file_key)
              file_metadata = JSON.parse(file_metadata_json)
            else
              file_metadata = {}
            end

            # Create decrypted file object
            decrypted_file = {
              'fileUid' => file['fileUid'],
              'fileKey' => Utils.bytes_to_base64(file_key), # Store decrypted key
              'url' => file['url'],
              'thumbnailUrl' => file['thumbnailUrl'],
              'name' => file_metadata['name'],
              'title' => file_metadata['title'] || file_metadata['name'],
              'type' => file_metadata['type'],
              'size' => file_metadata['size'],
              'lastModified' => file_metadata['lastModified']
            }

            decrypted_files << decrypted_file
          rescue StandardError => e
            @logger&.error("Failed to decrypt file #{file['fileUid']}: #{e.class}")
          end
        end

        # Create record object
        record = Dto::KeeperRecord.new(
          'recordUid' => record_uid,
          'folderUid' => encrypted_record['folderUid'],
          'innerFolderUid' => encrypted_record['innerFolderUid'],
          'isEditable' => encrypted_record['isEditable'],
          'data' => data,
          'revision' => encrypted_record['revision'],
          'files' => decrypted_files,
          'links' => encrypted_record['links'] || []
        )

        # Store record key for later use (e.g., file downloads)
        record.instance_variable_set(:@record_key, record_key)
        record.define_singleton_method(:record_key) { @record_key }

        record
      end

      # Get shared folder key by traversing up the folder hierarchy
      def get_shared_folder_key(folders, response_folders, parent_uid)
        while parent_uid
          # Find parent folder in response
          parent_folder = response_folders.find { |f| f['folderUid'] == parent_uid }
          return nil unless parent_folder

          # If parent has no parent, it's the shared folder root
          if !parent_folder['parent'] || parent_folder['parent'].empty?
            # Find the decrypted folder object
            shared_folder = folders.find { |f| f.uid == parent_uid }
            return shared_folder&.folder_key
          end

          # Continue up the hierarchy
          parent_uid = parent_folder['parent']
        end

        nil
      end

      # Decrypt folder
      def decrypt_folder(encrypted_folder, app_key, existing_folders = [], response_folders = [])
        folder_uid = encrypted_folder['folderUid']
        folder_parent = encrypted_folder['parent']

        @logger.debug("Decrypting folder #{folder_uid}, parent: #{folder_parent || 'none'}")

        # Determine the decryption key to use
        decryption_key = if !folder_parent || folder_parent.empty?
                           # Root folder - use app key
                           @logger.debug("Using app key for root folder #{folder_uid}")
                           app_key
                         else
                           # Child folder - use shared folder key
                           shared_folder_key = get_shared_folder_key(existing_folders, response_folders, folder_parent)
                           unless shared_folder_key
                             @logger.error("Cannot find shared folder key for parent #{folder_parent}")
                             return nil
                           end
                           @logger.debug("Using shared folder key from parent for folder #{folder_uid}")
                           shared_folder_key
                         end

        # Some folders might not have encryption data
        unless encrypted_folder['folderKey']
          # Create a basic folder object without decrypted data
          return Dto::KeeperFolder.new(
            'folderUid' => folder_uid,
            'folderKey' => nil,
            'data' => {},
            'name' => encrypted_folder['name'] || folder_uid,
            'parent' => folder_parent,
            'records' => []
          )
        end

        # Decrypt folder key
        folder_key_encrypted = Utils.base64_to_bytes(encrypted_folder['folderKey'])
        folder_key = if !folder_parent || folder_parent.empty?
                       # Root folder key uses AES-GCM
                       Crypto.decrypt_aes_gcm(folder_key_encrypted, decryption_key)
                     else
                       # Child folder key uses AES-CBC
                       Crypto.decrypt_aes_cbc(folder_key_encrypted, decryption_key)
                     end

        # Get folder name - either from encrypted data or direct field
        folder_name = ''
        folder_type = nil
        root_gcm = false

        # Check if there's a direct name field (unencrypted)
        if encrypted_folder['name']
          folder_name = encrypted_folder['name']
          @logger.debug("Using direct name field for folder #{folder_uid}")
        elsif encrypted_folder['data'] && !encrypted_folder['data'].empty?
          # Decrypt folder data if present
          begin
            data_encrypted = Utils.base64_to_bytes(encrypted_folder['data'])
            if folder_parent.nil? || folder_parent.empty?
              data_json, root_gcm = decrypt_root_folder_data(data_encrypted, folder_key)
              raise DecryptionError, 'Folder data is neither AES-GCM nor AES-CBC' unless data_json
            else
              data_json = Crypto.decrypt_aes_cbc(data_encrypted, folder_key)
            end
            begin
              data = JSON.parse(data_json)
            rescue StandardError
              raise unless root_gcm

              data = {}
            end
            folder_name = data['name'] || ''
            folder_type = data['folderType']
            @logger.debug("Successfully decrypted folder #{folder_uid}")
          rescue StandardError => e
            @logger.error("Failed to decrypt folder data for #{folder_uid}: #{e.class}")
            @logger.debug("Backtrace: #{e.backtrace.first(3).join("\n")}")
          end
        else
          @logger.debug("Folder #{folder_uid} has no name or data field - using UID as name")
          folder_name = folder_uid
        end

        # Decrypt records in this folder
        folder_records = []
        if encrypted_folder['records']
          encrypted_folder['records'].each do |encrypted_record|
            # Decrypt the record using folder key
            record = decrypt_record(encrypted_record, folder_key)

            # Set folder_uid on the record
            record.folder_uid = folder_uid if record
            folder_records << record if record
          rescue StandardError => e
            record_uid = encrypted_record['recordUid']
            @logger.error("Failed to decrypt record #{record_uid} in folder #{folder_uid}: #{e.class}")
          end
        end

        # Create folder object
        Dto::KeeperFolder.new(
          'folderUid' => folder_uid,
          'name' => folder_name,
          'folderType' => folder_type,
          'folderKey' => folder_key,
          'parent' => folder_parent,
          'records' => folder_records,
          'useGcm' => root_gcm
        )
      end

      # A root folder's data is AES-GCM for an NSF folder and AES-CBC for a classic one. Try GCM first,
      # then CBC. Do not pick the cipher from the data length. The server pads an NSF name with zero bytes
      # up to 255, and a GCM tag or a CBC block can end in 0x00, so trimming the zeros can cut real bytes.
      # A GCM tag check passes only at the true length. Real data ends in more than GCM_TAG_LENGTH zero
      # bytes only if the whole tag is zero, so try each length from the trimmed value up to
      # GCM_TAG_LENGTH bytes more. Returns [json, use_gcm], or nil when neither cipher reads the data.
      def decrypt_root_folder_data(data, folder_key)
        trimmed = data.bytesize
        trimmed -= 1 while trimmed.positive? && data.getbyte(trimmed - 1).zero?
        last = [data.bytesize, trimmed + Crypto::GCM_TAG_LENGTH].min
        (trimmed..last).each do |length|
          return [Crypto.decrypt_aes_gcm(data.byteslice(0, length), folder_key), true]
        rescue StandardError
          next
        end
        [Crypto.decrypt_aes_cbc(data, folder_key), false]
      rescue StandardError
        nil
      end

      def request_folders
        JSON.parse(post_query('get_folders', prepare_get_payload(nil)))
      end

      # Prepare get payload
      def prepare_get_payload(query_options = nil)
        payload = Dto::GetPayload.new
        payload.client_version = KeeperGlobals.client_version

        # Client ID should be URL-safe base64
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)

        # Public key is sent during initial binding only

        if query_options
          payload.requested_records = query_options.records_filter
          payload.requested_folders = query_options.folders_filter
          payload.request_links = query_options.request_links if query_options.request_links
        end

        payload
      end

      # Prepare create payload
      def prepare_create_payload(record_uid:, record_key:, folder_uid:, folder_key:, data:, subfolder_uid: nil)
        owner_public_key = @config.get_string(ConfigKeys::KEY_OWNER_PUBLIC_KEY)
        unless owner_public_key && !owner_public_key.empty?
          raise Error, 'Unable to create record - owner key is missing. Looks like application was created ' \
                       'using out of date client (Web Vault or Commander)'
        end

        owner_public_key_bytes = Utils.url_safe_str_to_bytes(owner_public_key)
        record_key_encrypted = Crypto.encrypt_ec(record_key, owner_public_key_bytes)

        payload = Dto::CreatePayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.record_uid = record_uid
        payload.record_key = Utils.bytes_to_base64(record_key_encrypted)
        payload.folder_uid = folder_uid
        payload.sub_folder_uid = subfolder_uid
        payload.data = Utils.bytes_to_base64(data)

        # Encrypt the record key with the folder key
        if folder_key
          folder_key_encrypted = Crypto.encrypt_aes_gcm(record_key, folder_key)
          payload.folder_key = Utils.bytes_to_base64(folder_key_encrypted)
        end

        payload
      end

      # NSF (Keeper Drive) record: the server keeps the record key wrapped with the key of the folder that holds the
      # record (AES-GCM, 60 bytes). The owner-key copy and the folderKey field of the classic payload are not sent.
      def prepare_drive_create_payload(record_uid:, record_key:, folder_uid:, folder_key:, data:, subfolder_uid: nil)
        payload = Dto::CreatePayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.record_uid = record_uid
        payload.record_key = Utils.bytes_to_base64(Crypto.encrypt_aes_gcm(record_key, folder_key))
        payload.folder_uid = folder_uid
        payload.sub_folder_uid = subfolder_uid
        payload.data = Utils.bytes_to_base64(data)
        payload
      end

      # Other payload preparation methods...

      # Post query to API
      def post_query(path, payload, config = nil)
        config ||= @config
        server = get_server(@hostname)
        url = "https://#{server}/api/rest/sm/v1/#{path}"

        # A federated (OIDC) configuration is checked before anything is encrypted or sent.
        federated = Oidc.oidc_config?(config)
        Oidc.validate_config!(config) if federated

        throttle_attempt = 0
        key_rotations = 0
        loop do
          # Generate transmission key
          key_id = server_public_key_id_for(config, federated)
          # a custom (IL5) server public key in config overrides the built-in key table.
          custom_public_key = custom_server_public_key(config, federated)
          transmission_key = generate_transmission_key(key_id, custom_public_key)

          # A federated client gets its token again for every attempt, so a rotated token is never
          # reused. The token is checked before any request is sent.
          oidc_token, oidc_source = federated ? resolve_oidc_token : nil

          # Encrypt and sign payload
          payload_json = payload.to_json
          encrypted_payload = encrypt_and_sign_payload(config, transmission_key, payload, payload_json,
                                                       oidc_token: oidc_token)

          # Make request
          # Use custom post function for read-only operations (get_secret, get_folders)
          # This enables caching for disaster recovery
          response = if @custom_post_function.equal?(CachingPostFunction) && path == 'get_secret'
                       CachingPostFunction.call(url, transmission_key, encrypted_payload, @verify_ssl_certs,
                                                app_key: config.get_bytes(ConfigKeys::KEY_APP_KEY),
                                                request_json: payload_json)
                     elsif @custom_post_function && (path == 'get_secret' || path == 'get_folders')
                       @custom_post_function.call(url, transmission_key, encrypted_payload, @verify_ssl_certs)
                     else
                       post_function(url, transmission_key, encrypted_payload)
                     end

          # Handle response
          if response.success?
            # Decrypt response if present
            if response.data && !response.data.empty?
              return Crypto.decrypt_aes_gcm(response.data, transmission_key.key)
            else
              return response.data
            end
          else
            # Throttle retry with exponential backoff + jitter. Checked before handle_http_error
            # (which still drives key-rotation retry). The backend answers 429; 403 stays accepted
            # because a second rate limiter may still use it. Do not narrow this to one status.
            # Any other status carrying a {"error":"throttled"} body is not retried.
            retry_after = parse_throttle(response)
            if [429, 403].include?(response.status_code) && !retry_after.nil?
              if throttle_attempt >= MAX_THROTTLE_RETRIES
                raise ThrottledError.new('throttled',
                                         "Request throttled by Keeper backend; exhausted #{MAX_THROTTLE_RETRIES} retries")
              end
              delay = throttle_delay(throttle_attempt, retry_after)
              @logger.warn("Request throttled (attempt #{throttle_attempt + 1}/#{MAX_THROTTLE_RETRIES}); " \
                           "retrying in #{delay.round(1)}s")
              sleep(delay)
              throttle_attempt += 1
              next
            end

            begin
              handle_http_error(response, config, federated: federated)
            rescue ServerError, NetworkError => e
              raise if !federated || e.is_a?(ThrottledError)

              raise oidc_request_error(response, oidc_source)
            end

            # The only retry handle_http_error asks for is a server key rotation. Stop if the server
            # keeps asking, so a configuration that cannot keep the new key id does not loop forever.
            key_rotations += 1
            if key_rotations > MAX_KEY_ROTATION_RETRIES
              @logger.error("The server asked for a different public key #{key_rotations} times; giving up")
              raise Error, "The server public key rotation did not complete after #{MAX_KEY_ROTATION_RETRIES} attempts"
            end
          end
        end
      end

      # The token for one federated request attempt, and the name of its source.
      def resolve_oidc_token
        Oidc.resolve_token(provider: @oidc_token_provider, token: @oidc_token)
      end

      # The error for a server rejection of a federated request. It keeps the HTTP status and the
      # server's error code and message. The original error becomes the cause.
      def oidc_request_error(response, token_source)
        body = begin
          JSON.parse(response.data.to_s)
        rescue JSON::ParserError
          nil
        end
        body = {} unless body.is_a?(Hash)
        result_code = body['result_code'] || body['error']
        Oidc.request_error(status_code: response.status_code, result_code: result_code&.to_s,
                           server_message: body['message']&.to_s, token_source: token_source)
      end

      # Generate transmission key
      def generate_transmission_key(key_id, custom_public_key = nil)
        # Get server public key. A custom (e.g. IL5) key overrides the built-in table,
        # which only covers ids 1..18 - IL5 uses id 20 supplied out-of-band via the OTT/config.
        if custom_public_key && !custom_public_key.empty?
          server_public_key_str = custom_public_key
        else
          server_public_key_str = KeeperGlobals::KEEPER_PUBLIC_KEYS[key_id.to_s]
          raise Error, "Unknown public key ID: #{key_id}" unless server_public_key_str
        end

        @logger.debug("Using server public key ID: #{key_id}")

        # Generate random key
        key = Crypto.generate_encryption_key_bytes
        @logger.debug('Generated transmission key')

        # Encrypt key with server public key
        server_public_key = Utils.url_safe_str_to_bytes(server_public_key_str)
        @logger.debug("Server public key bytes length: #{server_public_key.bytesize}")

        encrypted_key = Crypto.encrypt_ec(key, server_public_key)
        @logger.debug("Encrypted key length: #{encrypted_key.bytesize}")

        Dto::TransmissionKey.new(
          public_key_id: key_id,
          key: key,
          encrypted_key: encrypted_key
        )
      end

      # Encrypt and sign payload
      def encrypt_and_sign_payload(config, transmission_key, payload, payload_json = payload.to_json, oidc_token: nil)
        # Log the field names and the size only, never the values
        fields = payload.respond_to?(:to_h) ? payload.to_h.keys : []
        @logger.debug("Payload fields: #{fields.join(', ')} (#{payload_json.bytesize} bytes)")

        # Encrypt payload
        encrypted_payload = Crypto.encrypt_aes_gcm(payload_json, transmission_key.key)

        if oidc_token
          # A federated client has no private key, so nothing is signed. The token is encrypted with
          # this request's transmission key, as the payload is, and never sent in the clear.
          encrypted_token = Crypto.encrypt_aes_gcm(oidc_token.b, transmission_key.key)
          return Dto::EncryptedPayload.new(
            encrypted_payload: encrypted_payload,
            authorization: "EncryptedBearer #{Utils.bytes_to_base64(encrypted_token)}"
          )
        end

        # Generate signature
        signature_base = transmission_key.encrypted_key + encrypted_payload

        # After binding, use ECDSA signature with private key (not HMAC)
        private_key_bytes = config.get_bytes(ConfigKeys::KEY_PRIVATE_KEY)
        if private_key_bytes
          # Load private key
          private_key = load_ec_private_key(private_key_bytes)

          # Generate ECDSA signature
          signature = Crypto.sign_ec(signature_base, private_key)
          @logger.debug("Using ECDSA signature, length: #{signature.bytesize}")
        else
          # Fallback to HMAC with client key (for one-time token binding)
          client_key = config.get_string(ConfigKeys::KEY_CLIENT_KEY)
          if client_key
            signature_key = Utils.base64_to_bytes(client_key)
            signature = Crypto.generate_hmac(signature_key, signature_base)
            @logger.debug("Using HMAC signature, length: #{signature.bytesize}")
          else
            raise Error, 'No key available for signature'
          end
        end

        Dto::EncryptedPayload.new(
          encrypted_payload: encrypted_payload,
          signature: signature
        )
      end

      # Create Net::HTTP instance with proxy support
      # Configures proxy if @proxy_url is set
      def create_http_client(uri)
        if @proxy_url
          # Parse proxy URL
          proxy_uri = URI(@proxy_url)

          # Create HTTP client with proxy
          http = Net::HTTP.new(
            uri.host,
            uri.port,
            proxy_uri.host,
            proxy_uri.port,
            proxy_uri.user,
            proxy_uri.password
          )

          @logger.debug("Using HTTP proxy: #{proxy_uri.host}:#{proxy_uri.port}")
          @logger.debug("Proxy authentication: #{proxy_uri.user ? 'yes' : 'no'}")
        else
          # Create HTTP client without proxy
          http = Net::HTTP.new(uri.host, uri.port)
        end

        http
      end

      # Configure SSL for HTTP connection
      # Sets up certificate store and verification mode
      def configure_http_ssl(http)
        http.use_ssl = true

        if @verify_ssl_certs
          http.verify_mode = OpenSSL::SSL::VERIFY_PEER

          # Set up certificate store with system defaults
          # This ensures we use the system's trusted CA certificates
          store = OpenSSL::X509::Store.new
          store.set_default_paths

          # Note: We don't enable CRL checking by default because:
          # 1. CRL endpoints may be temporarily unreachable
          # 2. Many enterprise networks block CRL endpoints
          # 3. Certificate chain validation still provides strong security
          # If strict CRL checking is needed, it can be added via configuration option
          http.cert_store = store

          @logger.debug('SSL verification enabled with system certificate store')
          @logger.debug("OpenSSL version: #{OpenSSL::OPENSSL_VERSION}")
        else
          http.verify_mode = OpenSSL::SSL::VERIFY_NONE
          @logger.warn('SSL verification disabled - not recommended for production')
        end
      end

      # HTTP post function
      def post_function(url, transmission_key, encrypted_payload)
        uri = URI(url)

        @logger.debug("POST URL: #{url}")
        @logger.debug("PublicKeyId header: #{transmission_key.public_key_id}")
        @logger.debug("TransmissionKey header length: #{Utils.bytes_to_base64(transmission_key.encrypted_key).length} base64 characters")
        @logger.debug("Request body length: #{encrypted_payload.encrypted_payload.bytesize} bytes")

        request = Net::HTTP::Post.new(uri)
        request['Content-Type'] = 'application/octet-stream'
        request['PublicKeyId'] = transmission_key.public_key_id.to_s
        request['TransmissionKey'] = Utils.bytes_to_base64(transmission_key.encrypted_key)
        # "EncryptedBearer <base64>" for a federated (OIDC) client, else "Signature <base64>"
        bearer = encrypted_payload.authorization if encrypted_payload.respond_to?(:authorization)
        request['Authorization'] = bearer || "Signature #{Utils.bytes_to_base64(encrypted_payload.signature)}"
        request['Content-Length'] = encrypted_payload.encrypted_payload.bytesize.to_s
        request.body = encrypted_payload.encrypted_payload

        http = create_http_client(uri)
        configure_http_ssl(http)

        response = http.request(request)

        @logger.debug("Response status: #{response.code}")
        @logger.debug("Response body length: #{response.body&.bytesize || 0} bytes")
        @logger.debug("Response body (first 100 bytes): #{response.body&.[](0..100).inspect}") if response.body && !response.body.empty?

        Dto::KSMHttpResponse.new(
          status_code: response.code.to_i,
          data: response.body,
          http_response: response
        )
      rescue StandardError => e
        raise NetworkError, "HTTP request failed: #{e.message}"
      end

      # Handle HTTP errors
      def handle_http_error(response, config = nil, federated: false)
        error_data = JSON.parse(response.data)
        result_code = error_data['result_code'] || error_data['error']
        message = error_data['message']

        @logger.debug("Server error response: #{error_data.inspect}")

        # Handle specific errors
        case result_code
        when 'key'
          # Server wants different key
          key_id = error_data['key_id']
          # Use passed config or fall back to instance config
          config_to_use = config || @config
          custom_key = custom_server_public_key(config_to_use, federated)

          # when a custom (IL5) server public key is configured, the server rejecting it
          # cannot be fixed by switching to a built-in key, and retrying would loop on the same key.
          # Fail fast with actionable remediation instead.
          if custom_key && !custom_key.empty?
            raise Error, "Server rejected the custom server public key (requested key ID #{key_id.inspect}). " \
                         'The IL5 server public key may have rotated; update your IL5 KSM configuration ' \
                         '(serverPublicKey / serverPublicKeyId), e.g. by redeeming a freshly issued one-time token.'
          end

          raise Error, 'The public key is blank from the server' if key_id.nil?
          unless KeeperGlobals::KEEPER_PUBLIC_KEYS.key?(key_id.to_s)
            raise Error, "The public key at #{key_id} does not exist in the SDK"
          end

          @logger.info("Server requested key ID: #{key_id}")
          save_rotated_key_id(config_to_use, key_id.to_s, federated) if config_to_use
          nil # Retry
        else
          raise ErrorFactory.from_server_response(result_code, message)
        end
      rescue JSON::ParserError
        raise NetworkError.new("Server error: HTTP #{response.status_code}",
                               status_code: response.status_code,
                               response_body: response.data)
      end

      # Returns the throttle retry_after (>= 0) when +response+ is a backend throttle error
      # (result_code/error == "throttled"), otherwise nil so the caller falls through to
      # handle_http_error. Non-JSON / non-object bodies return nil. (KSM-876 / KSM-883)
      def parse_throttle(response)
        data = JSON.parse(response.data)
        return nil unless data.is_a?(Hash)

        result_code = data['result_code'] || data['error']
        return nil unless result_code == 'throttled'

        retry_after = begin
          Float(data['retry_after'])
        rescue ArgumentError, TypeError
          0.0
        end
        retry_after.negative? ? 0.0 : retry_after
      rescue JSON::ParserError
        nil
      end

      # Backoff delay (seconds) for a 0-based attempt: retry_after when > 0, otherwise exponential
      # backoff (BASE_THROTTLE_DELAY_SEC * 2**attempt -> 11, 22, 44, 88, 176s). A 0 to +25% jitter
      # is applied (one-sided so delay is always >= floor, preventing a retry before the backend's
      # 10s memcached window expires). rand(0.0..0.25) includes 0.25, so the longest wait is 220s.
      # The 5 waits total 341s to 426.25s, or 880s to 1100s when each retry_after is 176 or more.
      # No deadline bounds a call.
      def throttle_delay(attempt, retry_after = 0)
        base = retry_after.to_f.positive? ? retry_after.to_f : BASE_THROTTLE_DELAY_SEC * (2**attempt)
        base = MAX_THROTTLE_DELAY_SEC if base > MAX_THROTTLE_DELAY_SEC
        delay = base + base * rand(0.0..0.25)
        delay.negative? ? 0.0 : delay
      end

      # Get server hostname
      def get_server(hostname)
        return hostname if hostname.include?('.')

        # Look up in server list
        KeeperGlobals::KEEPER_SERVERS[hostname.upcase] || hostname
      end

      # Load EC private key from bytes
      def load_ec_private_key(private_key_bytes)
        # If it's already a key object, return it
        return private_key_bytes if private_key_bytes.is_a?(OpenSSL::PKey::EC)

        @logger.debug("Loading private key, bytes length: #{private_key_bytes.bytesize}")

        # Try to load as DER format first
        begin
          key = OpenSSL::PKey.read(private_key_bytes, nil)
          # Ensure it's an EC key
          if key.is_a?(OpenSSL::PKey::EC)
            @logger.debug('Successfully loaded EC private key from DER format')
            key
          else
            raise "Not an EC key, got #{key.class}"
          end
        rescue StandardError => e
          @logger.debug("DER format failed: #{e.message}, trying raw bytes")

          # If DER fails, it might be raw key bytes (32 bytes)
          if private_key_bytes.bytesize == 32
            begin
              # Create EC key from raw bytes (OpenSSL 3.0 compatible)
              group = OpenSSL::PKey::EC::Group.new('prime256v1')

              # Generate key components
              private_key_bn = OpenSSL::BN.new(private_key_bytes, 2)
              public_key_point = group.generator.mul(private_key_bn)

              # Create ASN1 sequence for the key
              asn1 = OpenSSL::ASN1::Sequence([
                                               OpenSSL::ASN1::Integer(1),
                                               OpenSSL::ASN1::OctetString(private_key_bytes),
                                               OpenSSL::ASN1::ObjectId('prime256v1', 0, :EXPLICIT),
                                               OpenSSL::ASN1::BitString(
                                                 public_key_point.to_octet_string(:uncompressed), 1, :EXPLICIT
                                               )
                                             ])

              # Create key from DER
              key = OpenSSL::PKey::EC.new(asn1.to_der)

              @logger.debug('Successfully created EC key from raw bytes')
              key
            rescue StandardError => raw_error
              @logger.debug("Raw bytes failed: #{raw_error.message}")
              raise CryptoError, "Failed to load private key: DER: #{e.message}, Raw: #{raw_error.message}"
            end
          else
            raise CryptoError,
                  "Failed to load private key: #{e.message} (got #{private_key_bytes.bytesize} bytes)"
          end
        end
      end

      # Keys of a hash record that are not record data. The SDK reads them for the update
      # and keeps them out of the encrypted JSON, as KeeperRecord#to_h does.
      HASH_RECORD_META_KEYS = %w[uid revision record_key].freeze
      private_constant :HASH_RECORD_META_KEYS

      def hash_record_data(record)
        record.reject { |k, _| HASH_RECORD_META_KEYS.include?(k.to_s) }
      end

      # The backend compares the revision as a number. Accept an Integer of 0 or more, or a
      # String of digits such as "7". Raise for any other value, so that a bad revision does
      # not change into the current revision on the server.
      def update_revision(revision, record_uid)
        return nil if revision.nil?
        return revision if revision.is_a?(Integer) && !revision.negative?
        return revision.to_i if revision.is_a?(String) && revision.match?(/\A\d+\z/)

        raise ArgumentError, "Record #{record_uid} has a revision that is not a whole number of 0 or more"
      end

      # Other helper methods...
      def prepare_update_payload(record_uid:, record_data:, record_key:, revision:, update_options: nil)
        payload = Dto::UpdatePayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.record_uid = record_uid
        payload.revision = revision

        if update_options
          payload.transaction_type = update_options.transaction_type

          # Handle links_to_remove
          if update_options.links_to_remove && !update_options.links_to_remove.empty?
            payload.links2_remove = update_options.links_to_remove

            # Filter fileRef field values - remove specified link UIDs from record data
            # This modifies the data hash before encryption (matches Python SDK behavior)
            fileref_field = record_data['fields']&.find { |f| f['type'] == 'fileRef' }
            if fileref_field && fileref_field['value'].is_a?(Array)
              original_values = fileref_field['value']
              filtered_values = original_values.reject { |uid| update_options.links_to_remove.include?(uid) }
              fileref_field['value'] = filtered_values if filtered_values.length != original_values.length
            end
          end
        end

        # Encrypt record data
        json_data = Utils.dict_to_json(record_data)
        encrypted_data = Crypto.encrypt_aes_gcm(json_data, record_key)
        payload.data = Utils.bytes_to_base64(encrypted_data)

        payload
      end

      def prepare_delete_payload(record_uids)
        payload = Dto::DeletePayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.record_uids = record_uids
        payload
      end

      def prepare_complete_transaction_payload(record_uid)
        payload = Dto::CompleteTransactionPayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.record_uid = record_uid
        payload
      end

      def prepare_create_folder_payload(folder_uid:, shared_folder_uid:, encrypted_folder_key:, data:, parent_uid:)
        payload = Dto::CreateFolderPayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.folder_uid = folder_uid
        payload.shared_folder_uid = shared_folder_uid
        payload.data = Utils.bytes_to_url_safe_str(data)
        payload.parent_uid = parent_uid

        # Use encrypted folder key (already encrypted with shared folder's key using AES-CBC)
        payload.shared_folder_key = Utils.bytes_to_url_safe_str(encrypted_folder_key)

        payload
      end

      def prepare_update_folder_payload(folder_uid:, data:)
        payload = Dto::UpdateFolderPayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.folder_uid = folder_uid
        payload.data = Utils.bytes_to_url_safe_str(data)
        payload
      end

      def post_delete_folder(folder_uids, force)
        response = post_query('delete_folder', prepare_delete_folder_payload(folder_uids, force))
        JSON.parse(response)['folders'] || []
      end

      def prepare_delete_folder_payload(folder_uids, force)
        payload = Dto::DeleteFolderPayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.folder_uids = folder_uids
        payload.force_deletion = force
        payload
      end

      def prepare_file_upload_payload(file_record_uid:, file_record_key:, file_record_data:, owner_record_uid:, owner_record_data:, owner_record_revision:, link_key:, file_size:)
        payload = Dto::FileUploadPayload.new
        payload.client_version = KeeperGlobals.client_version
        payload.client_id = @config.get_string(ConfigKeys::KEY_CLIENT_ID)
        payload.file_record_uid = file_record_uid
        payload.file_record_key = Utils.bytes_to_base64(file_record_key)
        payload.file_record_data = Utils.bytes_to_base64(file_record_data)
        payload.owner_record_uid = owner_record_uid
        payload.owner_record_data = Utils.bytes_to_base64(owner_record_data)
        payload.owner_record_revision = owner_record_revision
        payload.link_key = Utils.bytes_to_base64(link_key)
        payload.file_size = file_size
        payload
      end

      def upload_file_function(url, parameters, encrypted_file_data)
        uri = URI(url)

        # Parse parameters if it's a JSON string
        params_hash = parameters.is_a?(String) ? JSON.parse(parameters) : parameters

        # Build multipart form data
        # Form data should include both the file and the parameters
        form_data = params_hash.merge({ 'file' => encrypted_file_data })

        request = Net::HTTP::Post.new(uri)

        # Set form with file upload
        # The file field needs to be handled as binary data
        boundary = "----RubyMultipartPost#{rand(1000000)}"
        body = []

        # Add regular form fields first
        params_hash.each do |key, value|
          body << "--#{boundary}\r\n"
          body << "Content-Disposition: form-data; name=\"#{key}\"\r\n\r\n"
          body << "#{value}\r\n"
        end

        # Add file field
        body << "--#{boundary}\r\n"
        body << "Content-Disposition: form-data; name=\"file\"; filename=\"file\"\r\n"
        body << "Content-Type: application/octet-stream\r\n\r\n"
        body << encrypted_file_data
        body << "\r\n--#{boundary}--\r\n"

        request.body = body.join
        request['Content-Type'] = "multipart/form-data; boundary=#{boundary}"

        http = create_http_client(uri)
        configure_http_ssl(http)

        response = http.request(request)

        raise NetworkError, "File upload failed: HTTP #{response.code} - #{response.body}" unless response.code.to_i.between?(200, 299)

        true
      end
    end
  end
end
