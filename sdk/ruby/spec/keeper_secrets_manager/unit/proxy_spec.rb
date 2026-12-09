require 'spec_helper'

RSpec.describe 'Proxy Configuration' do
  describe 'proxy URL parsing and configuration' do
    it 'accepts proxy_url parameter in initialization' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      sm = KeeperSecretsManager.new(
        config: storage,
        proxy_url: 'http://proxy.example.com:8080'
      )

      expect(sm.instance_variable_get(:@proxy_url)).to eq('http://proxy.example.com:8080')
    end

    it 'uses HTTPS_PROXY environment variable if proxy_url not provided' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      ENV['HTTPS_PROXY'] = 'http://env-proxy.example.com:3128'

      sm = KeeperSecretsManager.new(config: storage)

      expect(sm.instance_variable_get(:@proxy_url)).to eq('http://env-proxy.example.com:3128')
    ensure
      ENV.delete('HTTPS_PROXY')
    end

    it 'prioritizes explicit proxy_url over environment variable' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      ENV['HTTPS_PROXY'] = 'http://env-proxy.example.com:3128'

      sm = KeeperSecretsManager.new(
        config: storage,
        proxy_url: 'http://explicit-proxy.example.com:8080'
      )

      expect(sm.instance_variable_get(:@proxy_url)).to eq('http://explicit-proxy.example.com:8080')
    ensure
      ENV.delete('HTTPS_PROXY')
    end

    it 'handles lowercase https_proxy environment variable' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      ENV['https_proxy'] = 'http://lowercase-proxy.example.com:8080'

      sm = KeeperSecretsManager.new(config: storage)

      expect(sm.instance_variable_get(:@proxy_url)).to eq('http://lowercase-proxy.example.com:8080')
    ensure
      ENV.delete('https_proxy')
    end

    it 'works without proxy when not configured' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      sm = KeeperSecretsManager.new(config: storage)

      expect(sm.instance_variable_get(:@proxy_url)).to be_nil
    end

    it 'supports authenticated proxy URLs' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      sm = KeeperSecretsManager.new(
        config: storage,
        proxy_url: 'http://user:pass@proxy.example.com:8080'
      )

      expect(sm.instance_variable_get(:@proxy_url)).to eq('http://user:pass@proxy.example.com:8080')
    end

    it 'raises ArgumentError for an empty proxy_url' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      expect {
        KeeperSecretsManager.new(config: storage, proxy_url: '')
      }.to raise_error(ArgumentError, /proxy_url/)
    end

    it 'raises ArgumentError for a proxy_url with no host' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      expect {
        KeeperSecretsManager.new(config: storage, proxy_url: 'http://')
      }.to raise_error(ArgumentError, /proxy_url/)
    end

    it 'raises ArgumentError for a proxy_url that is not an HTTP/HTTPS URL' do
      storage = KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })

      expect {
        KeeperSecretsManager.new(config: storage, proxy_url: 'not_a_url')
      }.to raise_error(ArgumentError, /proxy_url/)
    end
  end

  describe 'proxy credentials in errors and logs' do
    let(:storage) do
      KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })
    end

    it 'omits credentials from the error for a proxy_url with an unsupported scheme' do
      expect {
        KeeperSecretsManager.new(config: storage, proxy_url: 'socks5://proxyuser:pr0xyPassw0rd@proxy.example.com:1080')
      }.to raise_error(ArgumentError) do |e|
        expect(e.message).to match(/http or https URL/)
        expect(e.message).not_to include('pr0xyPassw0rd')
        expect(e.message).not_to include('proxyuser')
      end
    end

    it 'omits credentials from the error for a proxy_url that fails to parse' do
      expect {
        KeeperSecretsManager.new(config: storage, proxy_url: 'http://proxyuser:pr0xy Passw0rd@proxy.example.com:8080')
      }.to raise_error(ArgumentError) do |e|
        expect(e.message).to match(/http or https URL/)
        expect(e.message).not_to include('Passw0rd')
        expect(e.message).not_to include('proxyuser')
      end
    end

    it 'omits credentials from the debug log for a valid proxy_url' do
      log = StringIO.new

      KeeperSecretsManager.new(
        config: storage,
        proxy_url: 'http://proxyuser:pr0xyPassw0rd@proxy.example.com:8080',
        logger: Logger.new(log),
        log_level: Logger::DEBUG
      )

      expect(log.string).to include('proxy.example.com')
      expect(log.string).not_to include('pr0xyPassw0rd')
      expect(log.string).not_to include('proxyuser')
    end
  end
end
