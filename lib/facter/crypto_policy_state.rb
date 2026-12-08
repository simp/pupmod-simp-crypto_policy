# frozen_string_literal: true

# @summary Provides the state of the configured crypto policies
#
# @see update-crypto-policy(8)
#
# @return [Hash]
#
# @example Output Hash
#
#   {
#     'global_policy'             => 'POLICY_NAME:SUB_POLICY_ONE',
#     'global_policy_applied'     => BOOLEAN,
#     'sub_policies'              => ['SUB_POLICY_ONE'],
#     'post_quantum'              => BOOLEAN,
#     'global_policies_available' => ['POLICY_ONE', 'POLICY_TWO']
#     'sub_policies_available'    => ['SUB_POLICY_ONE', 'SUB_POLICY_TWO']
#   }
#
# * `global_policy` is the configured policy as `update-crypto-policies --show`
#   reports it, including any sub-policies.
# * `sub_policies` lists the sub-policies in `global_policy`.
# * `post_quantum` is true when the generated OpenSSH back-end
#   (`/etc/crypto-policies/back-ends/openssh.config`) offers post-quantum
#   (ML-KEM hybrid) key exchange, so it reflects the policy that was last
#   applied. It is absent when that file can't be read.
#
Facter.add('crypto_policy_state') do
  confine kernel: :linux

  crypto_policy_cmd = Facter::Core::Execution.which('update-crypto-policies')
  confine { crypto_policy_cmd }

  setcode do
    system_state = nil

    output = Facter::Core::Execution.execute(%(#{crypto_policy_cmd} --no-reload --show), on_fail: false)
    output = output.strip if output

    if output && !output.empty?
      system_state = {}

      system_state['global_policy'] = output.strip
      system_state['sub_policies'] = system_state['global_policy'].split(':').drop(1)

      output = Facter::Core::Execution.execute(%(#{crypto_policy_cmd} --no-reload --is-applied), on_fail: false)

      system_state['global_policy_applied'] = !Array(output).grep(%r{is applied}).empty? if output

      # This is everything past EL8.0
      global_policies = Dir.glob(['/usr/share/crypto-policies/policies/*.pol', '/etc/crypto-policies/policies/*.pol'])

      # Need available subpolicies to support users setting them
      sub_policies = Dir.glob(['/usr/share/crypto-policies/policies/modules/*.pmod', '/etc/crypto-policies/policies/modules/*.pmod'])

      # Fallback for 8.0
      if global_policies.empty?
        global_policies = Dir.glob('/usr/share/crypto-policies/*').select { |x| File.directory?(x) }
      end

      # The OpenSSH back-end's key exchange list includes the ML-KEM hybrids
      # exactly when the applied policy enables post-quantum algorithms.
      # Other back-ends can name ML-KEM while disabling it.
      ssh_back_end = '/etc/crypto-policies/back-ends/openssh.config'
      if File.readable?(ssh_back_end)
        system_state['post_quantum'] = File.read(ssh_back_end).each_line.any? do |line|
          line.match?(%r{\A\s*KexAlgorithms\s.*mlkem}i)
        end
      end

      system_state['global_policies_available'] = global_policies.map { |x| File.basename(x, '.pol') }.uniq
      system_state['sub_policies_available'] = sub_policies.map { |x| File.basename(x, '.pmod') }.uniq
    end

    system_state
  rescue => e
    Facter.warn("Failed to retrieve crypto policy state: #{e.message}")
    nil
  end
end
