# frozen_string_literal: true

require 'json'
require 'base64'
require 'securerandom'

# Builds a get_secret response with an NSF (Keeper Drive) folder, a legacy shared folder and a directly
# shared record, all encrypted as the vault sends them. An NSF folder entry has a "data" field and a
# legacy entry has data null. Both folder keys are wrapped with the app key (AES-GCM).
module NsfFixtures
  def nsf_b64(bytes)
    Base64.strict_encode64(bytes)
  end

  def nsf_encrypted_record(uid, title, wrapping_key)
    crypto = KeeperSecretsManager::Crypto
    record_key = crypto.generate_encryption_key_bytes
    data = JSON.generate({ 'title' => title, 'type' => 'login', 'fields' => [] })
    {
      'recordUid' => uid,
      'recordKey' => nsf_b64(crypto.encrypt_aes_gcm(record_key, wrapping_key)),
      'data' => nsf_b64(crypto.encrypt_aes_gcm(data, record_key)),
      'revision' => 1
    }
  end

  # name: nil builds a legacy entry. data_key overrides the key that encrypts the NSF folder data.
  def nsf_folder_entry(uid, app_key:, name: nil, data_key: nil, record_uid:, folder_key: nil)
    crypto = KeeperSecretsManager::Crypto
    folder_key ||= crypto.generate_encryption_key_bytes
    entry = {
      'folderUid' => uid,
      'folderKey' => nsf_b64(crypto.encrypt_aes_gcm(folder_key, app_key)),
      'data' => nil,
      'records' => [nsf_encrypted_record(record_uid, "record in #{uid}", folder_key)]
    }
    if name
      entry['data'] = nsf_b64(crypto.encrypt_aes_gcm(JSON.generate({ 'name' => name }), data_key || folder_key))
    end
    entry
  end

  # A root entry of a get_folders response: key wrapped with the app key, data in AES-CBC.
  def nsf_get_folders_root(uid, app_key:, name:)
    crypto = KeeperSecretsManager::Crypto
    folder_key = crypto.generate_encryption_key_bytes
    { 'folderUid' => uid,
      'folderKey' => nsf_b64(crypto.encrypt_aes_gcm(folder_key, app_key)),
      'data' => nsf_b64(crypto.encrypt_aes_cbc(JSON.generate({ 'name' => name }), folder_key)) }
  end

  # Answers get_folders and get_secret from responses (path => body hash) and appends
  # [path, decrypted request payload] to log for each request.
  def nsf_routed_post(responses, log)
    lambda do |url, transmission_key, encrypted_payload, _ssl|
      path = url.split('/').last
      request = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(encrypted_payload.encrypted_payload,
                                                                          transmission_key.key))
      log << [path, request]
      data = KeeperSecretsManager::Crypto.encrypt_aes_gcm(JSON.generate(responses.fetch(path)), transmission_key.key)
      KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
    end
  end

  def nsf_http_response(body_hash)
    ->(_url, transmission_key, _payload, _ssl) do
      data = KeeperSecretsManager::Crypto.encrypt_aes_gcm(JSON.generate(body_hash), transmission_key.key)
      KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
    end
  end
end

RSpec.configure { |c| c.include NsfFixtures }
