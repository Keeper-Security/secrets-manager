require 'spec_helper'
require 'json'
require 'logger'
require 'securerandom'
require 'stringio'

# get_folders as the first call on a freshly bound application. The scripted server answers the
# first get_folders with the bind reply (encryptedAppKey) and answers the next one with the folders.
# It accepts a write only after it has seen that second request, which is how the real server
# treats a client whose bind is not finished.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:utils) { KeeperSecretsManager::Utils }
  let(:ck) { KeeperSecretsManager::ConfigKeys }

  let(:app_key) { SecureRandom.random_bytes(32) }
  let(:client_key) { SecureRandom.random_bytes(32) }
  let(:folder_key) { SecureRandom.random_bytes(32) }
  let(:owner_keys) { crypto.generate_ecc_keys }
  let(:folder_uid) { 'KSM1046FolderUid000001' }

  let(:unbound_config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      ck::KEY_HOSTNAME => 'mock.keepersecurity.com',
      ck::KEY_CLIENT_ID => 'mock-client-id',
      ck::KEY_SERVER_PUBLIC_KEY_ID => '10',
      ck::KEY_PRIVATE_KEY => utils.bytes_to_base64(crypto.generate_ecc_keys[:private_key_bytes]),
      ck::KEY_CLIENT_KEY => utils.bytes_to_url_safe_str(client_key)
    )
  end

  let(:server) { { paths: [], bind_sent: false, finished: false } }

  def reply(transmission_key, hash)
    data = crypto.encrypt_aes_gcm(JSON.generate(hash), transmission_key.key)
    KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
  end

  def bind_reply
    {
      'encryptedAppKey' => utils.bytes_to_url_safe_str(crypto.encrypt_aes_gcm(app_key, client_key)),
      'appOwnerPublicKey' => owner_keys[:public_key_str]
    }
  end

  def folders_reply
    name = crypto.encrypt_aes_cbc(JSON.generate('name' => 'Shared'), folder_key)
    {
      'folders' => [{
        'folderUid' => folder_uid,
        'folderKey' => utils.bytes_to_base64(crypto.encrypt_aes_gcm(folder_key, app_key)),
        'data' => utils.bytes_to_base64(name)
      }]
    }
  end

  def scripted_post
    lambda do |url, transmission_key, _payload|
      path = url.split('/').last
      server[:paths] << path
      case path
      when 'get_folders'
        if server[:finished]
          reply(transmission_key, folders_reply)
        elsif !server[:bind_sent]
          server[:bind_sent] = true
          reply(transmission_key, bind_reply)
        else
          server[:finished] = true
          reply(transmission_key, folders_reply)
        end
      when 'create_secret'
        if server[:finished]
          KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: '')
        else
          KeeperSecretsManager::Dto::KSMHttpResponse.new(
            status_code: 403, data: JSON.generate('error' => 'access_denied', 'message' => 'bind not finished')
          )
        end
      end
    end
  end

  def build_manager(config)
    manager = described_class.new(config: config, logger: Logger.new(StringIO.new))
    allow(manager).to receive(:post_function) { |*args| scripted_post.call(*args) }
    manager
  end

  it 'binds on the first get_folders call, finishes the bind, and the same storage works again' do
    folders = build_manager(unbound_config).get_folders

    expect(folders.map(&:uid)).to eq([folder_uid])
    expect(folders.first.name).to eq('Shared')
    expect(server[:paths]).to eq(%w[get_folders get_folders])
    expect(unbound_config.get_bytes(ck::KEY_APP_KEY)).to eq(app_key)
    expect(unbound_config.get_string(ck::KEY_CLIENT_KEY)).to be_nil
    expect(unbound_config.get_string(ck::KEY_OWNER_PUBLIC_KEY)).not_to be_nil

    again = build_manager(unbound_config).get_folders

    expect(again.map(&:uid)).to eq([folder_uid])
    expect(server[:paths].length).to eq(3)
  end

  it 'lets a legacy create_secret work right after the first get_folders call' do
    manager = build_manager(unbound_config)
    folders = manager.get_folders
    options = KeeperSecretsManager::Dto::CreateOptions.new(folder_uid: folder_uid)

    uid = manager.create_secret_with_options(options, { 'type' => 'login', 'title' => 'bind test', 'fields' => [] },
                                             folders: folders)

    expect(uid).not_to be_nil
    expect(server[:paths]).to eq(%w[get_folders get_folders create_secret])
  end
end
