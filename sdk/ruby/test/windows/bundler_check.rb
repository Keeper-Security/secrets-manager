# frozen_string_literal: true

# Checks the installed keeper_secrets_manager gem in Bundler applications on native Windows.
# The Windows job in .github/workflows/test.ruby.yml runs this script after the cache scenarios:
#
#   ruby bundler_check.rb VERSION
#
# VERSION is the version of the gem that the job built and installed. Run the script without Bundler.
# For each Gemfile in GEMFILES, the script makes a bundle of the installed gems in a temporary folder
# (bundle install --local). Then it runs this file in that bundle as the probe:
#
#   bundle exec ruby bundler_check.rb probe VARIANT MODE VERSION GEM_FOLDER SEED
#
# The probe uses the disk cache. The script checks the result of the probe and the fiddle text in the
# standard error output of the probe. The script prints "BUNDLER CHECK PASS" when all checks pass.
# Otherwise it exits with status 1. The script uses the real cache folder of the account. It removes
# the cache entry before and after each probe.

require 'open3'
require 'rbconfig'
require 'securerandom'
require 'tmpdir'

# Helpers for the script and for the probe.
module BundlerCheck
  PASS = 'BUNDLER CHECK PASS'

  # The Gemfile lines after the SDK line, for each variant.
  GEMFILES = {
    'without-fiddle' => [],
    'with-fiddle' => ["gem 'fiddle', platforms: :windows"]
  }.freeze

  module_function

  def fail!(message)
    warn "BUNDLER CHECK FAIL: #{message}"
    exit 1
  end

  def check(condition, message)
    fail!(message) unless condition
  end

  def cache
    KeeperSecretsManager::Cache
  end

  def diagnose
    KeeperSecretsManager::Cache::WindowsStore.default.diagnose
  end

  def normalized(path)
    File.expand_path(path).tr('\\', '/').downcase
  end

  def log(title, text)
    puts "::group::#{title}", text.to_s.chomp, '::endgroup::'
  end

  # The bundle script of this Ruby, so each bundle command runs with the same Ruby.
  def bundle_command
    folders = [RbConfig::CONFIG['bindir'], Gem.bindir].uniq
    script = folders.map { |folder| File.join(folder, 'bundle') }.find { |path| File.file?(path) }
    [RbConfig.ruby, script || Gem.bin_path('bundler', 'bundle')]
  end

  # Checks that the cache has an entry with DATA, or no entry when DATA is nil.
  def expect_entry(data, message)
    check(cache.cache_exists? == !data.nil? && cache.get_cached_data == data&.b, message)
  end

  # Checks that the SDK comes from the installed gem with this version, and from no other folder.
  # Returns the gem folder.
  def installed_gem_folder(version)
    spec = Gem.loaded_specs['keeper_secrets_manager']
    check(spec && spec.version.to_s == version && KeeperSecretsManager::VERSION == version,
          "keeper_secrets_manager #{version} did not load as an installed gem")
    root = normalized(spec.full_gem_path)
    in_gem_folder = Gem.path.any? { |dir| root.start_with?("#{normalized(dir)}/gems/") }
    check(in_gem_folder, "The gem is not in a gem folder: #{root}")
    check_loaded_files(root)
    spec.full_gem_path
  end

  def check_loaded_files(root)
    features = $LOADED_FEATURES.grep(%r{/keeper_secrets_manager(?:/|\.rb\z)}i)
    check(features.all? { |path| normalized(path).start_with?("#{root}/") },
          'A keeper_secrets_manager file loaded from outside the installed gem')
    check($LOAD_PATH.none? { |path| path.tr('\\', '/').downcase.include?('/sdk/ruby/lib') },
          'A workspace folder is in the load path')
  end
end

# Runs without Bundler. It makes a bundle for each Gemfile variant and runs the probe in it.
module BundlerCheckRunner
  extend BundlerCheck

  # The result without fiddle in the Gemfile, for each Ruby series: the probe mode and a short part of
  # the Bundler message. With fiddle in the Gemfile, the mode is 'works' and no fiddle text shows.
  WITHOUT_FIDDLE = {
    '3.3' => ['works', nil],
    '3.4' => ['works', 'fiddle was loaded from the standard library'],
    '4.0' => ['no-backend', 'fiddle used to be loaded']
  }.freeze

  # Inherited settings that can change the bundle or the load path of a bundle command.
  INHERITED = /\A(?:BUNDLER?_.*|RUBYOPT|RUBYLIB|RUBYGEMS_GEMDEPS)\z/i

  module_function

  def windows?
    Gem.win_platform?
  end

  def run(version = nil)
    prepare(version)
    require 'keeper_secrets_manager'
    gem_folder = installed_gem_folder(version)
    check(KeeperSecretsManager::Cache::WindowsNative.load, 'The Windows cache backend did not load without Bundler')
    Dir.mktmpdir('ksm-bundler-') do |root|
      BundlerCheck::GEMFILES.each_key { |variant| check_variant(root, variant, version, gem_folder) }
    end
    puts BundlerCheck::PASS
  end

  # KSM_CACHE_DIR turns off the disk cache. KSM_DEBUG can add text to the output. The script removes
  # both, also for the probes.
  def prepare(version)
    $stdout.sync = true
    check(version, 'Usage: ruby bundler_check.rb VERSION')
    check(!defined?(Bundler), 'Run this script without Bundler')
    check(windows?, 'The Bundler check needs native Windows')
    expectation('without-fiddle')
    %w[KSM_CACHE_DIR KSM_DEBUG].each { |name| ENV.delete(name) }
  end

  def expectation(variant)
    return ['works', nil] if variant == 'with-fiddle'

    series = RUBY_VERSION[/\A\d+\.\d+/]
    WITHOUT_FIDDLE.fetch(series) { fail!("No Bundler expectation for Ruby #{series}. Add one to WITHOUT_FIDDLE.") }
  end

  def check_variant(root, variant, version, gem_folder)
    folder = make_bundle(root, variant, version)
    mode, message = expectation(variant)
    seed = seed_entry
    stderr = run_probe(folder, [variant, mode, version, gem_folder, seed])
    check_message(variant, stderr, message)
    # A probe that uses the disk cache removes the entry. A probe without the backend must not change it.
    expect_entry(mode == 'works' ? nil : seed, "#{variant}: the cache entry after the probe is wrong")
  ensure
    clear_entry
  end

  # Makes a bundle of installed gems in a new folder, and returns the folder.
  def make_bundle(root, variant, version)
    folder = File.join(root, variant)
    Dir.mkdir(folder)
    lines = ["source 'https://rubygems.org'", "gem 'keeper_secrets_manager', '#{version}'",
             *BundlerCheck::GEMFILES.fetch(variant)]
    File.write(File.join(folder, 'Gemfile'), "#{lines.join("\n")}\n")
    log("#{variant}: Gemfile", lines.join("\n"))
    log("#{variant}: bundle config list", bundle(folder, 'config', 'list'))
    log("#{variant}: bundle install --local", bundle(folder, 'install', '--local'))
    folder
  end

  # The environment of each bundle command. It removes inherited Bundler settings and Ruby options.
  # The bundle uses the installed gems of this Ruby.
  def bundler_env(folder)
    ENV.keys.grep(INHERITED).to_h { |name| [name, nil] }.merge(
      'BUNDLE_GEMFILE' => File.join(folder, 'Gemfile'),
      'BUNDLE_APP_CONFIG' => File.join(folder, 'app-config'),
      'BUNDLE_USER_HOME' => File.join(folder, 'user-home'),
      'BUNDLE_PATH__SYSTEM' => 'true'
    )
  end

  def bundle(folder, *arguments)
    output, status = Open3.capture2e(bundler_env(folder), *bundle_command, *arguments, chdir: folder)
    check(status.success?, "bundle #{arguments.join(' ')} failed:\n#{output}")
    output
  end

  # Runs the probe in the bundle, and returns its standard error output.
  def run_probe(folder, arguments)
    variant = arguments.first
    command = [*bundle_command, 'exec', RbConfig.ruby, File.expand_path(__FILE__), 'probe', *arguments]
    stdout, stderr, status = capture(folder, command)
    log("#{variant}: probe (exit #{status.exitstatus})", "#{stdout}\nStandard error output:\n#{stderr}")
    passed = status.success? && stdout.lines.map(&:strip).include?("#{BundlerCheck::PASS} probe #{variant}")
    check(passed, "The probe failed for #{variant}")
    stderr
  end

  # Returns the standard output, the standard error output and the status of a bundle command.
  def capture(folder, command)
    stdout, stderr, status = Open3.capture3(bundler_env(folder), *command, chdir: folder)
    [stdout.scrub, stderr.scrub, status]
  end

  def check_message(variant, stderr, message)
    if message
      check(stderr.include?(message), "#{variant}: the standard error output does not contain '#{message}'")
    else
      check(!stderr.match?(/fiddle/i), "#{variant}: the standard error output contains fiddle text")
    end
  end

  # Removes the cache entry, then saves a new entry for the probe.
  def seed_entry
    clear_entry
    seed = "bundler check seed #{SecureRandom.hex(8)}"
    return seed if cache.save_cache(seed) == seed.bytesize

    fail!("The script cannot save a cache entry without Bundler. diagnose returns #{diagnose.inspect}")
  end

  def clear_entry
    cache.clear_cache
    expect_entry(nil, 'The cache entry is still there after clear_cache')
  end
end

# Runs in the bundle, with bundle exec. MODE is 'works' or 'no-backend'.
module BundlerCheckProbe
  extend BundlerCheck

  module_function

  def run(variant, mode, version, gem_folder, seed)
    check(defined?(Bundler), 'Run the probe with bundle exec')
    check_dependencies(variant)
    require 'keeper_secrets_manager'
    same_gem = normalized(installed_gem_folder(version)) == normalized(gem_folder)
    check(same_gem, 'The bundle uses another copy of the SDK')
    puts "Bundler #{Bundler::VERSION}; Ruby #{RUBY_VERSION} #{RUBY_PLATFORM}"
    mode == 'works' ? cache_works(seed) : cache_skipped
    puts "#{BundlerCheck::PASS} probe #{variant}"
  end

  # Checks that the probe runs in the bundle of the variant.
  def check_dependencies(variant)
    names = Bundler.definition.dependencies.map(&:name).sort
    expected = BundlerCheck::GEMFILES.fetch(variant).map { |line| line[/\Agem '([^']+)'/, 1] }
    check(names == (expected << 'keeper_secrets_manager').sort, "The bundle has the dependencies #{names.inspect}")
  end

  def expect_diagnose(reason)
    result = diagnose
    check(result == reason, "diagnose returns #{result.inspect}, not #{reason.inspect}")
  end

  # The SDK reads the entry of the script, then saves, reads and removes its own entry.
  def cache_works(seed)
    expect_diagnose(:ok)
    expect_entry(seed, 'The probe cannot read the entry of the script')
    data = "bundler check #{SecureRandom.hex(8)}"
    check(cache.save_cache(data) == data.bytesize, 'save_cache did not save the entry')
    expect_entry(data, 'The probe cannot read its own entry')
    cache.clear_cache
    expect_entry(nil, 'clear_cache did not remove the entry')
    puts "The disk cache works. Fiddle: #{$LOADED_FEATURES.grep(%r{/fiddle\.(?:rb|so)\z}i).join(', ')}"
  end

  # The SDK skips the disk cache. It does not see, save or remove the entry of the script.
  def cache_skipped
    expect_diagnose(:backend_unavailable)
    check(cache.save_cache('bundler check').nil?, 'save_cache did not return nil')
    expect_entry(nil, 'The probe can see the entry without the backend')
    cache.clear_cache
    puts 'The SDK skips the disk cache'
  end
end

if $PROGRAM_NAME == __FILE__
  if ARGV.first == 'probe'
    BundlerCheckProbe.run(*ARGV.drop(1))
  else
    BundlerCheckRunner.run(*ARGV)
  end
end
