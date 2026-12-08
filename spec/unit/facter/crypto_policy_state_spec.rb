# frozen_string_literal: true

require 'spec_helper'
require 'facter'
require 'facter/crypto_policy_state'

describe :crypto_policy_state, type: :fact do
  subject(:fact) { Facter.fact(:crypto_policy_state) }

  on_supported_os.each do |os, os_facts|
    before :each do
      Facter.clear

      allow(Dir).to receive(:glob).and_call_original
      allow(Facter::Core::Execution).to receive(:which).and_call_original
      allow(Facter::Core::Execution).to receive(:execute).and_call_original
    end

    context "on #{os}" do
      let(:facts) { os_facts }

      before :each do
        allow(Facter.fact(:kernel)).to receive(:value).and_return(facts[:kernel])
      end

      context 'with a functional update-crypto-policies command' do
        before :each do
          allow(Facter::Core::Execution).to receive(:which)
            .with('update-crypto-policies')
            .and_return('/usr/bin/update-crypto-policies')
          allow(Facter::Core::Execution).to receive(:execute)
            .with(%(/usr/bin/update-crypto-policies --no-reload --show), on_fail: false)
            .and_return("DEFAULT\n")
          allow(Dir).to receive(:glob)
            .with(['/usr/share/crypto-policies/policies/*.pol', '/etc/crypto-policies/policies/*.pol'])
            .and_return(
              [
                '/usr/share/crypto-policies/policies/DEFAULT.pol',
                '/usr/share/crypto-policies/policies/LEGACY.pol',
                '/etc/crypto-policies/policies/DEFAULT.pol',
                '/etc/crypto-policies/policies/CUSTOM.pol',
              ],
            )
          allow(File).to receive(:readable?).and_call_original
          allow(File).to receive(:readable?).with('/etc/crypto-policies/back-ends/openssh.config').and_return(false)
        end

        context 'when applied' do
          before :each do
            allow(Facter::Core::Execution).to receive(:execute)
              .with('/usr/bin/update-crypto-policies --no-reload --is-applied', on_fail: false)
              .and_return("The configured policy is applied\n")
          end

          it 'does not use the deprecated Facter::Util::Resolution.which' do
            expect(Facter::Util::Resolution).not_to receive(:which).with('update-crypto-policies')
            fact.value
          end

          it do
            expect(Facter.fact('crypto_policy_state').value).to include(
              {
                'global_policy'             => 'DEFAULT',
                'global_policy_applied'     => true,
                'global_policies_available' => ['DEFAULT', 'LEGACY', 'CUSTOM'],
              },
            )
          end

          it 'reports no sub-policies in effect' do
            expect(fact.value).to include({ 'sub_policies' => [] })
          end

          it 'omits post_quantum when the OpenSSH back-end is missing' do
            expect(fact.value).not_to have_key('post_quantum')
          end

          context 'with sub-policies in effect' do
            before :each do
              allow(Facter::Core::Execution).to receive(:execute)
                .with(%(/usr/bin/update-crypto-policies --no-reload --show), on_fail: false)
                .and_return("FIPS:OSPP:PQ\n")
            end

            it 'reports them' do
              expect(fact.value).to include({ 'global_policy' => 'FIPS:OSPP:PQ', 'sub_policies' => ['OSPP', 'PQ'] })
            end
          end

          context 'with the OpenSSH back-end' do
            let(:back_end) { '/etc/crypto-policies/back-ends/openssh.config' }

            before :each do
              allow(File).to receive(:readable?).with(back_end).and_return(true)
              allow(File).to receive(:read).and_call_original
              allow(File).to receive(:read).with(back_end).and_return(content)
            end

            context 'offering ML-KEM key exchange' do
              let(:content) { "Ciphers aes256-gcm@openssh.com\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n" }

              it { expect(fact.value).to include({ 'post_quantum' => true }) }
            end

            context 'without ML-KEM key exchange' do
              let(:content) { "Ciphers aes256-gcm@openssh.com\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n" }

              it { expect(fact.value).to include({ 'post_quantum' => false }) }
            end

            context 'naming ML-KEM outside the key exchange list' do
              let(:content) { "# mlkem768x25519-sha256 disabled\nKexAlgorithms curve25519-sha256\n" }

              it { expect(fact.value).to include({ 'post_quantum' => false }) }
            end
          end

          context 'with sub-policies' do
            before :each do
              allow(Dir).to receive(:glob)
                .with(['/usr/share/crypto-policies/policies/modules/*.pmod', '/etc/crypto-policies/policies/modules/*.pmod'])
                .and_return(['/usr/share/crypto-policies/policies/modules/sub_policy.pmod'])
            end

            it 'returns the crypto policy state' do
              expect(fact.value).to include({ 'sub_policies_available' => ['sub_policy'] })
            end
          end
        end

        context 'when not applied' do
          before :each do
            allow(Facter::Core::Execution).to receive(:execute)
              .with('/usr/bin/update-crypto-policies --no-reload --is-applied', on_fail: false)
              .and_return("The configured policy is NOT applied\n")
          end

          it do
            expect(Facter.fact('crypto_policy_state').value).to include(
              {
                'global_policy'             => 'DEFAULT',
                'global_policy_applied'     => false,
                'global_policies_available' => ['DEFAULT', 'LEGACY', 'CUSTOM'],
              },
            )
          end
        end
      end

      context 'when update-crypto-policies is not available' do
        before :each do
          allow(Facter::Core::Execution).to receive(:which).with('update-crypto-policies').and_return(nil)
        end

        it 'returns nil' do
          expect(fact.value).to be_nil
        end
      end
    end
  end

  context 'on a non-Linux host' do
    before :each do
      allow(Facter.fact(:kernel)).to receive(:value).and_return('windows')
    end

    it 'returns nil' do
      expect(fact.value).to be_nil
    end
  end
end
