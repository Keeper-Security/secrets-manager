# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'base64'
require 'securerandom'
require 'stringio'

# The vault replaces the whole encrypted folder data on update_folder, so a rename that sends only the name
# erases the folder color and every other field.
RSpec.describe KeeperSecretsManager::Core::SecretsManager, 'update_folder keeps folder metadata' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:utils) { KeeperSecretsManager::Utils }
  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:rich_data) do
    {
      'name' => 'Old',
      'color' => 'red',
      'extra' => { 'nested' => { 'list' => [1, nil, false, 0], 'text' => 'café ☃' } },
      'nothing' => nil,
      'flag' => false,
      'zero' => 0
    }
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
  let(:requests) { [] }

  def serve(*fixtures)
    queue = fixtures.dup
    allow(sm).to receive(:post_query) do |path, payload|
      requests << path
      @update = payload if path == 'update_folder'
      queue.size > 1 ? queue.shift[:json] : queue.first[:json]
    end
  end

  def update_data(key, cipher)
    bytes = utils.url_safe_str_to_bytes(@update.data)
    JSON.parse(cipher == :gcm ? crypto.decrypt_aes_gcm(bytes, key) : crypto.decrypt_aes_cbc(bytes, key))
  end

  def folders(subfolder_options)
    build_folders_response(
      app_key: app_key,
      folders: [
        { uid: 'SHARED', parent: nil, name: 'Root' },
        { uid: 'SUB', parent: 'SHARED', name: 'Old' }.merge(subfolder_options)
      ]
    )
  end

  it 'renames a CBC subfolder and keeps every other field, nested, null, false, 0 and Unicode (AC2, AC3, AC7)' do
    fixture = folders(cipher: :cbc, data: rich_data)
    serve(fixture)

    expect(sm.update_folder('SUB', 'New')).to be(true)

    expect(update_data(fixture[:keys]['SUB'], :cbc)).to eq(rich_data.merge('name' => 'New'))
  end

  it 'renames a GCM subfolder with its own cipher and keeps the color (AC3)' do
    fixture = folders(cipher: :gcm, data: rich_data)
    serve(fixture)

    sm.update_folder('SUB', 'New')

    expect(update_data(fixture[:keys]['SUB'], :gcm)).to eq(rich_data.merge('name' => 'New'))
  end

  it 'reads the folders again when the data is missing and uses the refreshed key and data (AC4)' do
    stale = folders(cipher: :cbc, omit_data: true)
    fresh = folders(cipher: :cbc, data: rich_data)
    serve(stale, fresh)

    sm.update_folder('SUB', 'New')

    expect(requests.count('get_folders')).to eq(2)
    expect(update_data(fresh[:keys]['SUB'], :cbc)).to eq(rich_data.merge('name' => 'New'))
  end

  it 'raises and sends no update when the data stays missing (AC5)' do
    serve(folders(cipher: :cbc, omit_data: true))

    expect { sm.update_folder('SUB', 'New') }.to raise_error(KeeperSecretsManager::Error, /SUB/)
    expect(requests).not_to include('update_folder')
  end
end
