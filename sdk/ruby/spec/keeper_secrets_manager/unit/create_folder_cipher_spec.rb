# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'base64'
require 'securerandom'
require 'stringio'

# create_folder must write classic subfolders with AES-CBC (64-byte wrapped key, CBC data).
# Ruby 17.x, Python and Commander cannot read a classic subfolder whose key is wrapped with AES-GCM.
RSpec.describe KeeperSecretsManager::Core::SecretsManager, '#create_folder cipher' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:utils) { KeeperSecretsManager::Utils }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:fixture) do
    build_folders_response(
      app_key: app_key,
      folders: [
        { uid: 'SHARED', parent: nil, name: 'Shared' },
        { uid: 'SUBCBC', parent: 'SHARED', name: 'Existing', cipher: :cbc }
      ]
    )
  end
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
  end
  let(:sm) { described_class.new(config: config, logger: Logger.new(StringIO.new)) }
  let(:sent) { [] }

  before do
    allow(sm).to receive(:post_query) do |path, payload|
      sent << payload if path == 'create_folder'
      fixture[:json]
    end
  end

  def wrapped_key(payload)
    utils.url_safe_str_to_bytes(payload.shared_folder_key)
  end

  it 'wraps the new key with AES-CBC under a shared folder parent (AC1)' do
    sm.create_folder('New', parent_uid: 'SHARED')

    wrapped = wrapped_key(sent.last)
    expect(wrapped.bytesize).to eq(64)
    expect(crypto.decrypt_aes_cbc(wrapped, fixture[:keys]['SHARED']).bytesize).to eq(32)
    expect { crypto.decrypt_aes_gcm(wrapped, fixture[:keys]['SHARED']) }
      .to raise_error(KeeperSecretsManager::DecryptionError)
  end

  it 'wraps the new key with the shared folder key under a subfolder parent (AC1)' do
    sm.create_folder('Nested', parent_uid: 'SUBCBC')

    wrapped = wrapped_key(sent.last)
    expect(wrapped.bytesize).to eq(64)
    expect(crypto.decrypt_aes_cbc(wrapped, fixture[:keys]['SHARED']).bytesize).to eq(32)
  end

  it 'encrypts the folder data with AES-CBC under the new folder key (AC2)' do
    sm.create_folder('New', parent_uid: 'SHARED')

    folder_key = crypto.decrypt_aes_cbc(wrapped_key(sent.last), fixture[:keys]['SHARED'])
    data = utils.url_safe_str_to_bytes(sent.last.data)
    expect(JSON.parse(crypto.decrypt_aes_cbc(data, folder_key))).to eq('name' => 'New')
    expect { crypto.decrypt_aes_gcm(data, folder_key) }
      .to raise_error(KeeperSecretsManager::DecryptionError)
  end

  it 'creates a folder that get_secrets reads back with its name (AC3)' do
    sm.create_folder('New', parent_uid: 'SHARED')
    created = sent.last
    body = JSON.parse(fixture[:json])
    body['folders'] << {
      'folderUid' => created.folder_uid,
      'parent' => created.parent_uid || created.shared_folder_uid,
      'folderKey' => Base64.strict_encode64(wrapped_key(created)),
      'data' => Base64.strict_encode64(utils.url_safe_str_to_bytes(created.data)),
      'records' => []
    }
    allow(sm).to receive(:post_query).and_return(JSON.generate(body))

    folders = sm.get_secrets(full_response: true).folders

    expect(folders.map(&:name)).to contain_exactly('Shared', 'Existing', 'New')
  end
end
