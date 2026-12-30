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

  describe 'percent-encoded proxy credentials' do
    let(:storage) do
      KeeperSecretsManager::Storage::InMemoryStorage.new({
        'hostname' => 'keepersecurity.com',
        'clientId' => Base64.strict_encode64('test-client'),
        'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32))
      })
    end
    let(:target) { URI('https://keepersecurity.com/api/rest/sm/v1/get_secret') }

    # Build the Net::HTTP object that the SDK uses for a request. It does not connect.
    def proxy_client(storage, target, **options)
      KeeperSecretsManager.new(config: storage, **options).send(:create_http_client, target)
    end

    {
      'a percent-encoded password' =>
        ['http://svc:p%40ss%2Fword@proxy.corp:8080', 'svc', 'p@ss/word'],
      'a percent-encoded user name' =>
        ['http://ops%40corp%2Fsvc:Pl4inPw@proxy.corp:8080', 'ops@corp/svc', 'Pl4inPw'],
      'a colon in the password' =>
        ['http://svc:S3cr:et@proxy.corp:8080', 'svc', 'S3cr:et'],
      'a plain password' =>
        ['http://svc:Pl4inW0rd7@proxy.corp:8080', 'svc', 'Pl4inW0rd7'],
      'a literal plus sign in the password' =>
        ['http://svc:pl+us7q@proxy.corp:8080', 'svc', 'pl+us7q'],
      'an encoded plus sign in the password' =>
        ['http://svc:pl%2Bus7q@proxy.corp:8080', 'svc', 'pl+us7q'],
      'an encoded percent sign in the password' =>
        ['http://svc:50%25off7q@proxy.corp:8080', 'svc', '50%off7q'],
      'a user name with no password' =>
        ['http://svc@proxy.corp:8080', 'svc', nil]
    }.each do |shape, (proxy_url, user, password)|
      it "sends the decoded user name and password for #{shape}" do
        http = proxy_client(storage, target, proxy_url: proxy_url)

        aggregate_failures do
          expect(http.proxy?).to be(true)
          expect(http.proxy_address).to eq('proxy.corp')
          expect(http.proxy_port).to eq(8080)
          expect(http.proxy_user).to eq(user)
          expect(http.proxy_pass).to eq(password)
        end
      end
    end

    it 'decodes a password from HTTPS_PROXY' do
      saved = ENV['HTTPS_PROXY']
      ENV['HTTPS_PROXY'] = 'http://envsvc:e%40nv%2Fpw9@env-proxy.corp:3128'
      begin
        http = proxy_client(storage, target)

        aggregate_failures do
          expect(http.proxy_address).to eq('env-proxy.corp')
          expect(http.proxy_port).to eq(3128)
          expect(http.proxy_user).to eq('envsvc')
          expect(http.proxy_pass).to eq('e@nv/pw9')
        end
      ensure
        saved.nil? ? ENV.delete('HTTPS_PROXY') : ENV['HTTPS_PROXY'] = saved
      end
    end

    it 'sends no user name or password for a proxy_url without them' do
      http = proxy_client(storage, target, proxy_url: 'http://proxy.corp:8080')

      aggregate_failures do
        expect(http.proxy_address).to eq('proxy.corp')
        expect(http.proxy_port).to eq(8080)
        expect(http.proxy_user).to be_nil
        expect(http.proxy_pass).to be_nil
      end
    end

    it 'logs neither the encoded nor the decoded password' do
      log = StringIO.new
      http = proxy_client(
        storage, target,
        proxy_url: 'http://qzuser:Qz%40Kp7%2FWx%25m@proxy.corp:8080',
        logger: Logger.new(log), log_level: Logger::DEBUG
      )

      aggregate_failures do
        expect(http.proxy_pass).to eq('Qz@Kp7/Wx%m')
        expect(log.string).to include('Using HTTP proxy: proxy.corp:8080')
        expect(log.string).to include('Proxy authentication: yes')
        %w[Qz%40Kp7%2FWx%25m Qz@Kp7/Wx%m Kp7 qzuser].each do |part|
          expect(log.string).not_to include(part)
        end
      end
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
  end
end
