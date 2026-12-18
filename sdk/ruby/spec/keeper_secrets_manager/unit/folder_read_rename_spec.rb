# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'base64'
require 'securerandom'
require 'stringio'

# A subfolder key wrapped with AES-GCM is 60 bytes, one wrapped with AES-CBC is 64 bytes. Reads dispatch on
# that length, and a rename must write the folder's own cipher so older readers keep working.
RSpec.describe KeeperSecretsManager::Core::SecretsManager, 'folder read and rename' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:utils) { KeeperSecretsManager::Utils }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:fixture) do
    build_folders_response(
      app_key: app_key,
      folders: [
        { uid: 'SHARED', parent: nil, name: 'RootNameZq' },
        { uid: 'SUBCBC', parent: 'SHARED', name: 'CbcNameZq', cipher: :cbc },
        { uid: 'SUBGCM', parent: 'SHARED', name: 'GcmNameZq', cipher: :gcm }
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
  let(:log) { StringIO.new }
  let(:sm) do
    described_class.new(config: config, logger: Logger.new(log), log_level: Logger::DEBUG)
  end
  let(:updates) { [] }

  before do
    allow(sm).to receive(:post_query) do |path, payload|
      updates << payload if path == 'update_folder'
      fixture[:json]
    end
  end

  it 'reads a 60-byte and a 64-byte subfolder and sets use_gcm from the key length (AC2)' do
    folders = sm.get_folders.to_h { |f| [f.uid, f] }

    expect(folders['SUBCBC'].name).to eq('CbcNameZq')
    expect(folders['SUBCBC'].use_gcm).to be(false)
    expect(folders['SUBGCM'].name).to eq('GcmNameZq')
    expect(folders['SUBGCM'].use_gcm).to be(true)
  end

  it 'renames a CBC subfolder with AES-CBC under its own key (AC3)' do
    sm.update_folder('SUBCBC', 'Renamed')

    data = utils.url_safe_str_to_bytes(updates.last.data)
    expect(JSON.parse(crypto.decrypt_aes_cbc(data, fixture[:keys]['SUBCBC']))).to eq('name' => 'Renamed')
  end

  it 'renames a GCM subfolder with AES-GCM under its own key (AC3)' do
    sm.update_folder('SUBGCM', 'Renamed')

    data = utils.url_safe_str_to_bytes(updates.last.data)
    expect(JSON.parse(crypto.decrypt_aes_gcm(data, fixture[:keys]['SUBGCM']))).to eq('name' => 'Renamed')
  end

  it 'writes no folder name to the log at debug level (AC4)' do
    sm.get_folders
    sm.get_secrets(full_response: true)
    sm.update_folder('SUBCBC', 'RenamedNameZq')

    expect(log.string.scan(/\w*NameZq/)).to be_empty
  end
end
