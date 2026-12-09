require 'spec_helper'
require 'tmpdir'

RSpec.describe 'inspect redaction' do
  let(:app_key) { 'APPKEY-MARKER-0123456789abcdef!!' }
  let(:private_key) { 'PRIVATEKEY-MARKER-b64-dummy' }
  let(:config_hash) do
    {
      'hostname' => 'keepersecurity.com',
      'clientId' => Base64.strict_encode64('test-client'),
      'appKey' => Base64.strict_encode64(app_key),
      'privateKey' => private_key
    }
  end

  def secrets_in(text)
    [app_key, Base64.strict_encode64(app_key), private_key].select { |s| text.include?(s) }
  end

  it 'SecretsManager#inspect holds no key, config or proxy credential' do
    storage = KeeperSecretsManager::Storage::InMemoryStorage.new(config_hash)
    sm = KeeperSecretsManager.new(
      config: storage,
      proxy_url: 'http://proxy-user-marker:proxy-pass-marker@proxy.example.com:8080',
      logger: Logger.new(StringIO.new)
    )

    [sm.inspect, "#{sm}"].each do |text|
      expect(secrets_in(text)).to eq([])
      expect(text).not_to include('proxy-user-marker')
      expect(text).not_to include('proxy-pass-marker')
    end
  end

  it 'InMemoryStorage#inspect holds no stored value' do
    storage = KeeperSecretsManager::Storage::InMemoryStorage.new(config_hash)

    [storage.inspect, "#{storage}"].each { |text| expect(secrets_in(text)).to eq([]) }
  end

  it 'FileStorage#inspect holds no stored value' do
    Dir.mktmpdir do |dir|
      storage = KeeperSecretsManager::Storage::FileStorage.new(File.join(dir, 'config.json'))
      storage.instance_variable_set(:@data, config_hash)

      [storage.inspect, "#{storage}"].each { |text| expect(secrets_in(text)).to eq([]) }
    end
  end

  it 'CachingStorage#inspect holds no cached or wrapped value' do
    base = KeeperSecretsManager::Storage::InMemoryStorage.new(config_hash)
    storage = KeeperSecretsManager::Storage::CachingStorage.new(base)
    storage.get_string('privateKey')
    storage.get_string('appKey')

    [storage.inspect, "#{storage}"].each { |text| expect(secrets_in(text)).to eq([]) }
  end
end
