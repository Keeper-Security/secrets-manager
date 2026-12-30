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

    {
      'a space in the password' => 'http://proxyuser:pr0xy Passw0rd@proxy.example.com:8080',
      'a space in the host' => 'http://proxyuser:pr0xyPassw0rd@proxy example.com:8080',
      'a bad IPv6 host' => 'http://proxyuser:pr0xyPassw0rd@[::zz]:8080',
      'a bad percent escape' => 'http://proxyuser:pr0xyPassw0rd@proxy%zz.example.com:8080',
      'a letter in the port' => 'http://proxyuser:pr0xyPassw0rd@proxy.example.com:80a0'
    }.each do |shape, bad_url|
      it "keeps credentials out of the error cause for a proxy_url with #{shape}" do
        expect {
          KeeperSecretsManager.new(config: storage, proxy_url: bad_url)
        }.to raise_error(ArgumentError) do |e|
          expect(e.cause).to be_nil
          expect(e.full_message(highlight: false)).not_to include('Passw0rd')
          expect(e.full_message(highlight: false)).not_to include('proxyuser')
        end
      end
    end

    it 'keeps credentials out of the error cause for a malformed HTTPS_PROXY' do
      saved = ENV['HTTPS_PROXY']
      ENV['HTTPS_PROXY'] = 'http://proxyuser:pr0xy Passw0rd@proxy.example.com:8080'
      begin
        expect {
          KeeperSecretsManager.new(config: storage)
        }.to raise_error(ArgumentError) do |e|
          expect(e.message).to match(/http or https URL/)
          expect(e.cause).to be_nil
          expect(e.full_message(highlight: false)).not_to include('Passw0rd')
          expect(e.full_message(highlight: false)).not_to include('proxyuser')
        end
      ensure
        saved.nil? ? ENV.delete('HTTPS_PROXY') : ENV['HTTPS_PROXY'] = saved
      end
    end

    # In each value the parser reads part of the credential as the host and port: an unescaped
    # / ? # or @ in the credential, or no host at all. Each listed part is credential text that
    # the parser puts in the host or port, so a log line or a connection error can show it.
    {
      'digits and a slash in the password' =>
        ['http://alicef1:493817/x@proxy.example.com:8080', %w[alicef1 493817]],
      'a valid port number and a slash in the password' =>
        ['http://bobf1:30128/k9zqw@proxy.corp:3128', %w[bobf1 30128]],
      'a question mark in the password' =>
        ['http://carolf1:47311?qw7zt@proxy.example.com:8080', %w[carolf1 47311]],
      'a hash in the password' =>
        ['http://davef1:58212#rt5yu@proxy.example.com:8080', %w[davef1 58212]],
      'a slash in the user name' =>
        ['http://erinf1/lm3xc:hp8vb@proxy.example.com:8080', %w[erinf1]],
      'an at sign and a slash in the password' =>
        ['http://frankf1:gh4nm@jk6pl/vb2cx@proxy.example.com:8080', %w[jk6pl]],
      'digits and no host' =>
        ['http://ivanf1:846203', %w[ivanf1 846203]]
    }.each do |shape, (bad_url, secret_parts)|
      it "rejects a proxy_url with #{shape} and keeps the credential out of errors and logs" do
        log = StringIO.new

        aggregate_failures do
          expect {
            KeeperSecretsManager.new(
              config: storage, proxy_url: bad_url, logger: Logger.new(log), log_level: Logger::DEBUG
            )
          }.to raise_error(ArgumentError) do |e|
            expect(e.message).to match(/http or https URL/)
            expect(e.cause).to be_nil
            secret_parts.each do |part|
              expect(e.message).not_to include(part)
              expect(e.full_message(highlight: false)).not_to include(part)
            end
          end
          expect(log.string).to be_empty
        end
      end
    end

    it 'rejects an HTTPS_PROXY with digits and a slash in the password' do
      saved = ENV['HTTPS_PROXY']
      ENV['HTTPS_PROXY'] = 'http://gracef1:30129/x@proxy.example.com:8080'
      log = StringIO.new
      begin
        aggregate_failures do
          expect {
            KeeperSecretsManager.new(config: storage, logger: Logger.new(log), log_level: Logger::DEBUG)
          }.to raise_error(ArgumentError) do |e|
            expect(e.message).to match(/http or https URL/)
            expect(e.cause).to be_nil
            expect(e.full_message(highlight: false)).not_to include('gracef1')
            expect(e.full_message(highlight: false)).not_to include('30129')
          end
          expect(log.string).to be_empty
        end
      ensure
        saved.nil? ? ENV.delete('HTTPS_PROXY') : ENV['HTTPS_PROXY'] = saved
      end
    end

    {
      'a password and no host' => 'http://svc:S3cr3t@',
      'a slash in the password' => 'http://svc:pa/ss@proxy.corp:8080',
      'a slash in the password and no scheme' => 'svc:pa/ss@proxy.corp:8080',
      'a raw at sign in the password' => 'http://svc:p@ss@proxy.corp:8080'
    }.each do |shape, bad_url|
      it "omits credentials from the error for a proxy_url with #{shape}" do
        expect {
          KeeperSecretsManager.new(config: storage, proxy_url: bad_url)
        }.to raise_error(ArgumentError) do |e|
          expect(e.message).to match(/http or https URL/)
          expect(e.cause).to be_nil
          %w[svc: S3cr3t pa/ss p@ss].each do |part|
            expect(e.full_message(highlight: false)).not_to include(part)
          end
        end
      end
    end

    it 'accepts a percent-encoded password and logs neither form of it' do
      log = StringIO.new

      sm = KeeperSecretsManager.new(
        config: storage,
        proxy_url: 'http://svc:p%40ss%2Fw0rd@proxy.corp:8080',
        logger: Logger.new(log),
        log_level: Logger::DEBUG
      )

      expect(sm.instance_variable_get(:@proxy_url)).to eq('http://svc:p%40ss%2Fw0rd@proxy.corp:8080')
      expect(log.string).to include('Proxy configuration: http://proxy.corp:8080')
      expect(log.string).not_to include('p%40ss%2Fw0rd')
      expect(log.string).not_to include('p@ss/w0rd')
      expect(log.string).not_to include('svc:')
    end

    {
      'a trailing slash' => ['http://proxyuser:pr0xyPassw0rd@proxy.example.com:8080/', 'http://proxy.example.com:8080'],
      'an IPv6 host' => ['http://proxyuser:pr0xyPassw0rd@[2001:db8::1]:8080', 'http://[2001:db8::1]:8080']
    }.each do |shape, (good_url, logged_endpoint)|
      it "accepts an authenticated proxy_url with #{shape}" do
        log = StringIO.new

        sm = KeeperSecretsManager.new(
          config: storage, proxy_url: good_url, logger: Logger.new(log), log_level: Logger::DEBUG
        )

        expect(sm.instance_variable_get(:@proxy_url)).to eq(good_url)
        expect(log.string).to include("Proxy configuration: #{logged_endpoint}")
        expect(log.string).not_to include('pr0xyPassw0rd')
        expect(log.string).not_to include('proxyuser')
      end
    end

    it 'rejects a proxy_url with a port outside 1 to 65535' do
      %w[http://proxy.example.com:0 http://proxy.example.com:65536].each do |bad_url|
        expect {
          KeeperSecretsManager.new(config: storage, proxy_url: bad_url)
        }.to raise_error(ArgumentError, /http or https URL/)
      end
    end

    {
      'the lowest port' => 'http://proxy.example.com:1',
      'the highest port' => 'http://proxy.example.com:65535',
      'a path with no at sign' => 'http://proxyuser:pr0xyPassw0rd@proxy.example.com:3128/proxy.pac'
    }.each do |shape, good_url|
      it "accepts a proxy_url with #{shape}" do
        sm = KeeperSecretsManager.new(config: storage, proxy_url: good_url)

        expect(sm.instance_variable_get(:@proxy_url)).to eq(good_url)
      end
    end

    it 'omits credentials from the proxy log lines of a request' do
      log = StringIO.new
      sm = KeeperSecretsManager.new(
        config: storage,
        proxy_url: 'http://proxyuser:pr0xyPassw0rd@proxy.example.com:8080',
        logger: Logger.new(log),
        log_level: Logger::DEBUG
      )

      http = sm.send(:create_http_client, URI('https://keepersecurity.com/api/rest/sm/v1/get_secret'))

      expect(http.proxy_address).to eq('proxy.example.com')
      expect(log.string).to include('Using HTTP proxy: proxy.example.com:8080')
      expect(log.string).to include('Proxy authentication: yes')
      expect(log.string).not_to include('pr0xyPassw0rd')
      expect(log.string).not_to include('proxyuser')
    end
  end
end
