// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>

#include <bls24/bls24.h>

#include <llmq/params.h>
#include <util/std23.h>

#include <arith_uint256.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <common/system.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <logging.h>
#include <script/solver.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <pubkey.h>
#include <util/strencodings.h>
#include <versionbits.h>

#include <cassert>
#include <cstdint>
#include <limits>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <vector>

static void ReadVersionBitsArgs(
    const ArgsManager& args,
    std::unordered_map<Consensus::DeploymentPos, CChainParams::VersionBitsParameters>& version_bits_parameters,
    std::string_view only_deployment = {});

static int ParsePQCLInt(const std::string& value, const std::string& what)
{
    int32_t parsed;
    if (!ParseInt32(value, &parsed)) {
        throw std::runtime_error(strprintf("Invalid %s (%s)", what, value));
    }
    return parsed;
}

static void ReadPQCLArgs(const ArgsManager& args, CChainParams::PQCLOptions& options)
{
    if (args.IsArgSet("-pqclparams")) {
        const std::vector<std::string> params{SplitString(args.GetArg("-pqclparams", ""), ':')};
        if (params.size() < 4 || params.size() > 8) {
            throw std::runtime_error("-pqclparams malformed, expecting <scheme>:<size>:<threshold>:<cycle>"
                                     "(:<enforce_height>(:<freeze_height>(:<contest_window>(:<registration_lead>))))");
        }
        if (params[0] == "mldsa65") {
            options.scheme = 1;
        } else if (params[0] == "xmss") {
            options.scheme = 2;
        } else {
            throw std::runtime_error(strprintf("Invalid -pqclparams scheme (%s), expecting mldsa65 or xmss", params[0]));
        }
        options.chainlocks = CChainParams::PQCLOptions::Quorum{ParsePQCLInt(params[1], "-pqclparams size"),
                                                               ParsePQCLInt(params[2], "-pqclparams threshold"),
                                                               ParsePQCLInt(params[3], "-pqclparams cycle")};
        if (params.size() > 4) options.enforce_height = ParsePQCLInt(params[4], "-pqclparams enforce_height");
        if (params.size() > 5) options.freeze_height = ParsePQCLInt(params[5], "-pqclparams freeze_height");
        if (params.size() > 6) options.freeze_contest_window = ParsePQCLInt(params[6], "-pqclparams contest_window");
        if (params.size() > 7) {
            options.freeze_registration_lead = ParsePQCLInt(params[7], "-pqclparams registration_lead");
            if (*options.freeze_registration_lead < 1) {
                throw std::runtime_error("-pqclparams registration_lead must be at least one block");
            }
        }
        if ((options.enforce_height && *options.enforce_height < -1) || (options.freeze_height && *options.freeze_height < -1)) {
            throw std::runtime_error("-pqclparams heights must be -1 (never) or a block height");
        }
        if (options.freeze_contest_window &&
            (*options.freeze_contest_window < 0 ||
             (*options.freeze_contest_window > 0 && options.freeze_height.value_or(-1) < *options.freeze_contest_window))) {
            throw std::runtime_error("-pqclparams contest_window must lie between 0 and the freeze height");
        }
        LogPrintf("Setting pqcl parameters to %s\n", args.GetArg("-pqclparams", ""));
    }
    if (args.IsArgSet("-pqclregschemes")) {
        uint8_t schemes{0};
        for (const std::string& name : SplitString(args.GetArg("-pqclregschemes", ""), ',')) {
            if (name == "mldsa65") {
                schemes |= 0x01;
            } else if (name == "xmss") {
                schemes |= 0x02;
            } else {
                throw std::runtime_error(
                    strprintf("Invalid -pqclregschemes scheme (%s), expecting mldsa65, xmss or both with a comma", name));
            }
        }
        options.registration_schemes = schemes;
        LogPrintf("Setting pqcl registration schemes to %s\n", args.GetArg("-pqclregschemes", ""));
    }
    if (args.IsArgSet("-pqclactivationheight")) {
        options.activation_height = ParsePQCLInt(args.GetArg("-pqclactivationheight", ""), "-pqclactivationheight");
        if (*options.activation_height < 1) {
            throw std::runtime_error("-pqclactivationheight must be a block height above the genesis block");
        }
        LogPrintf("Setting pqcl activation height to %d\n", *options.activation_height);
    }
    if (args.IsArgSet("-pqclplatformparams")) {
        const std::vector<std::string> params{SplitString(args.GetArg("-pqclplatformparams", ""), ':')};
        if (params.size() != 3) {
            throw std::runtime_error("-pqclplatformparams malformed, expecting <size>:<threshold>:<cycle>");
        }
        options.platform = CChainParams::PQCLOptions::Quorum{ParsePQCLInt(params[0], "-pqclplatformparams size"),
                                                             ParsePQCLInt(params[1], "-pqclplatformparams threshold"),
                                                             ParsePQCLInt(params[2], "-pqclplatformparams cycle")};
        LogPrintf("Setting pqcl platform quorum parameters to %s\n", args.GetArg("-pqclplatformparams", ""));
    }
}

static void ReadPQMNArgs(const ArgsManager& args, CChainParams::PQMNOptions& options)
{
    const auto read_height = [&](const std::string& name, std::optional<int>& out) {
        if (!args.IsArgSet(name)) return;
        int32_t parsed;
        if (!ParseInt32(args.GetArg(name, ""), &parsed) || parsed < -1) {
            throw std::runtime_error(strprintf("Invalid %s (%s): expecting a block height, or -1 for never", name,
                                               args.GetArg(name, "")));
        }
        out = parsed;
        LogPrintf("Setting %s to %d\n", name.substr(1), parsed);
    };
    read_height("-pqmnactivationheight", options.activation_height);
    read_height("-pqmnregheight", options.registration_height);
    read_height("-pqmndeadlineheight", options.deadline_height);
    if (args.IsArgSet("-pqmnmnauthgrace")) {
        int32_t parsed;
        if (!ParseInt32(args.GetArg("-pqmnmnauthgrace", ""), &parsed) || parsed < 0) {
            throw std::runtime_error(strprintf("Invalid -pqmnmnauthgrace (%s): expecting a number of blocks",
                                               args.GetArg("-pqmnmnauthgrace", "")));
        }
        options.mnauth_grace_blocks = parsed;
    }
}

static void ReadAdaptiveBlockSizeArgs(const ArgsManager& args,
                                      std::optional<CChainParams::AdaptiveBlockSizeOptions>& options)
{
    if (!args.IsArgSet("-adaptiveblocksize")) return;

    const std::string arg{args.GetArg("-adaptiveblocksize", "")};
    const std::vector<std::string> fields{SplitString(arg, ':')};
    CChainParams::AdaptiveBlockSizeOptions parsed{};
    const auto read_field = [&](size_t pos, std::optional<uint64_t>& out) {
        if (fields.size() <= pos) return true;
        uint64_t value;
        if (!ParseUInt64(fields[pos], &value)) return false;
        out = value;
        return true;
    };
    if (fields.empty() || fields.size() > 4 || !ParseInt32(fields[0], &parsed.activation_height) ||
        !read_field(1, parsed.ceiling_bytes) || !read_field(2, parsed.gamma_reciprocal) ||
        !read_field(3, parsed.theta_reciprocal) || !parsed.IsValid()) {
        throw std::runtime_error(strprintf("Invalid -adaptiveblocksize=<height>[:<ceiling>[:<gammareciprocal>[:<thetareciprocal>]]] (%s): "
                                           "the height is at least 1, the ceiling is between 2000000 and %d bytes and the reciprocals are at least 1 and not so large that a full block could not move the limit",
                                           arg, Consensus::AdaptiveBlockSizeParams::MAX_CEILING_BYTES));
    }
    LogPrintf("Setting adaptive block size parameters to %s\n", arg);
    options = parsed;
}

static void ReadRegTestActivationArgs(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    for (const std::string& arg : args.GetArgs("-testactivationheight")) {
        const auto found{arg.find('@')};
        if (found == std::string::npos) {
            throw std::runtime_error(strprintf("Invalid format (%s) for -testactivationheight=name@height.", arg));
        }

        const auto value{arg.substr(found + 1)};
        int32_t height;
        if (!ParseInt32(value, &height) || height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%s) for -testactivationheight=name@height.", arg));
        }

        const auto deployment_name{arg.substr(0, found)};
        if (const auto buried_deployment = GetBuriedDeployment(deployment_name)) {
            options.activation_heights[*buried_deployment] = height;
        } else {
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height.", arg));
        }
    }

    ReadVersionBitsArgs(args, options.version_bits_parameters);
}

static void ReadVersionBitsArgs(
    const ArgsManager& args,
    std::unordered_map<Consensus::DeploymentPos, CChainParams::VersionBitsParameters>& version_bits_parameters,
    std::string_view only_deployment)
{
    if (!args.IsArgSet("-vbparams")) return;

    for (const std::string& strDeployment : args.GetArgs("-vbparams")) {
        // Entries for other deployments are not looked at, well formed or not
        if (!only_deployment.empty() && !strDeployment.starts_with(std::string{only_deployment} + ":")) continue;
        std::vector<std::string> vDeploymentParams = SplitString(strDeployment, ':');
        if (vDeploymentParams.size() != 3 && vDeploymentParams.size() != 4 && vDeploymentParams.size() != 6 && vDeploymentParams.size() != 9) {
            throw std::runtime_error("Version bits parameters malformed, expecting "
                    "<deployment>:<start>:<end> or "
                    "<deployment>:<start>:<end>:<min_activation_height> or "
                    "<deployment>:<start>:<end>:<min_activation_height>:<window>:<threshold> or "
                    "<deployment>:<start>:<end>:<min_activation_height>:<window>:<thresholdstart>:<thresholdmin>:<falloffcoeff>:<useehf>");
        }
        CChainParams::VersionBitsParameters vbparams{};
        if (!ParseInt64(vDeploymentParams[1], &vbparams.start_time)) {
            throw std::runtime_error(strprintf("Invalid nStartTime (%s)", vDeploymentParams[1]));
        }
        if (!ParseInt64(vDeploymentParams[2], &vbparams.timeout)) {
            throw std::runtime_error(strprintf("Invalid nTimeout (%s)", vDeploymentParams[2]));
        }
        if (vDeploymentParams.size() >= 4) {
            if (!ParseInt32(vDeploymentParams[3], &vbparams.min_activation_height)) {
                throw std::runtime_error(strprintf("Invalid min_activation_height (%s)", vDeploymentParams[3]));
            }
        } else {
            vbparams.min_activation_height = 0;
        }
        if (vDeploymentParams.size() >= 6) {
            if (!ParseInt64(vDeploymentParams[4], &vbparams.window_size)) {
                throw std::runtime_error(strprintf("Invalid nWindowSize (%s)", vDeploymentParams[4]));
            }
            if (!ParseInt64(vDeploymentParams[5], &vbparams.threshold_start)) {
                throw std::runtime_error(strprintf("Invalid nThresholdStart (%s)", vDeploymentParams[5]));
            }
        }
        if (vDeploymentParams.size() == 9) {
            if (!ParseInt64(vDeploymentParams[6], &vbparams.threshold_min)) {
                throw std::runtime_error(strprintf("Invalid nThresholdMin (%s)", vDeploymentParams[6]));
            }
            if (!ParseInt64(vDeploymentParams[7], &vbparams.falloff_coeff)) {
                throw std::runtime_error(strprintf("Invalid nFalloffCoeff (%s)", vDeploymentParams[7]));
            }
            if (!ParseInt64(vDeploymentParams[8], &vbparams.use_ehf)) {
                throw std::runtime_error(strprintf("Invalid nUseEHF (%s)", vDeploymentParams[8]));
            }
        }
        bool found = false;
        for (int j=0; j < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++j) {
            if (vDeploymentParams[0] == VersionBitsDeploymentInfo[j].name) {
                // Optional Dash fields left at -1 keep any value set by an earlier -vbparams
                // for the same deployment, as UpdateVersionBitsParameters() did before.
                auto& entry = version_bits_parameters[Consensus::DeploymentPos(j)];
                if (vbparams.window_size == -1) vbparams.window_size = entry.window_size;
                if (vbparams.threshold_start == -1) vbparams.threshold_start = entry.threshold_start;
                if (vbparams.threshold_min == -1) vbparams.threshold_min = entry.threshold_min;
                if (vbparams.falloff_coeff == -1) vbparams.falloff_coeff = entry.falloff_coeff;
                if (vbparams.use_ehf == -1) vbparams.use_ehf = entry.use_ehf;
                entry = vbparams;
                found = true;
                LogPrintf("Setting version bits activation parameters for %s to start=%ld, timeout=%ld, min_activation_height=%ld, window=%ld, thresholdstart=%ld, thresholdmin=%ld, falloffcoeff=%ld, useehf=%ld\n",
                          vDeploymentParams[0], vbparams.start_time, vbparams.timeout, vbparams.min_activation_height, vbparams.window_size, vbparams.threshold_start, vbparams.threshold_min, vbparams.falloff_coeff, vbparams.use_ehf);
                break;
            }
        }
        if (!found) {
            throw std::runtime_error(strprintf("Invalid deployment (%s)", vDeploymentParams[0]));
        }
    }
}

/** Post-quantum output settings, which a devnet and a regtest take alike. */
static void ReadPQArgs(const ArgsManager& args, CChainParams::PQOptions& options)
{
    for (const std::string& arg : args.GetArgs("-pqvbparams")) {
        const std::vector<std::string> fields = SplitString(arg, ':');
        if (fields.size() != 6) {
            throw std::runtime_error("Post-quantum version bits parameters malformed, expecting "
                                     "<deployment>:<start>:<end>:<min_activation_height>:<window>:<threshold>");
        }
        Consensus::DeploymentPos pos;
        if (fields[0] == VersionBitsDeploymentInfo[Consensus::DEPLOYMENT_PQ].name) {
            pos = Consensus::DEPLOYMENT_PQ;
        } else if (fields[0] == VersionBitsDeploymentInfo[Consensus::DEPLOYMENT_PQ_LOCKDOWN].name) {
            pos = Consensus::DEPLOYMENT_PQ_LOCKDOWN;
        } else {
            throw std::runtime_error(strprintf("Invalid deployment (%s) for -pqvbparams, expecting pq or pq_lockdown", fields[0]));
        }
        CChainParams::VersionBitsParameters vb{};
        if (!ParseInt64(fields[1], &vb.start_time) || !ParseInt64(fields[2], &vb.timeout) ||
            !ParseInt32(fields[3], &vb.min_activation_height) || vb.min_activation_height < 0 ||
            !ParseInt64(fields[4], &vb.window_size) || vb.window_size < 1 ||
            !ParseInt64(fields[5], &vb.threshold_start) || vb.threshold_start < 1 || vb.threshold_start > vb.window_size) {
            throw std::runtime_error(strprintf("Invalid -pqvbparams value (%s)", arg));
        }
        options.version_bits_parameters[pos] = vb;
        LogPrintf("Setting version bits activation parameters for %s to start=%ld, timeout=%ld, min_activation_height=%ld, window=%ld, threshold=%ld\n",
                  fields[0], vb.start_time, vb.timeout, vb.min_activation_height, vb.window_size, vb.threshold_start);
    }
    if (args.IsArgSet("-pqretirementgrace")) {
        const int64_t grace{args.GetIntArg("-pqretirementgrace", 0)};
        if (grace < 1 || grace > 1'000'000) {
            throw std::runtime_error(strprintf("Invalid -pqretirementgrace (%d), expecting 1 to 1000000 blocks", grace));
        }
        options.retirement_grace = static_cast<int>(grace);
        LogPrintf("Setting pqretirementgrace=%d\n", grace);
    }
    if (args.IsArgSet("-pqmnpayoutswithretirement")) {
        options.masternode_payouts_with_retirement = args.GetBoolArg("-pqmnpayoutswithretirement", true);
        LogPrintf("Setting pqmnpayoutswithretirement=%d\n", *options.masternode_payouts_with_retirement);
    }
    if (args.IsArgSet("-pqmnpayoutheight")) {
        const int64_t height{args.GetIntArg("-pqmnpayoutheight", 0)};
        if (height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid -pqmnpayoutheight (%d)", height));
        }
        options.masternode_payout_height = static_cast<int>(height);
        LogPrintf("Setting pqmnpayoutheight=%d\n", height);
    }
    if (args.IsArgSet("-pqtesttripwirekey")) {
        const std::string hex{args.GetArg("-pqtesttripwirekey", "")};
        const CPubKey key{ParseHex(hex)};
        if (!IsHex(hex) || !key.IsCompressed() || !key.IsFullyValid()) {
            throw std::runtime_error(strprintf("Invalid -pqtesttripwirekey (%s), expecting a compressed secp256k1 public key in hex", hex));
        }
        options.test_tripwire_key = std::vector<unsigned char>{key.begin(), key.end()};
        LogPrintf("Setting pqtesttripwirekey=%s: the post-quantum tripwire of this chain can be tripped by whoever has that key\n", hex);
    }
}

static void ReadRegTestDIP3Args(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    if (!args.IsArgSet("-dip3params")) return;

    std::string strParams = args.GetArg("-dip3params", "");
    std::vector<std::string> vParams = SplitString(strParams, ':');
    if (vParams.size() != 2) {
        throw std::runtime_error("DIP3 parameters malformed, expecting <activation>:<enforcement>");
    }
    int nDIP3ActivationHeight, nDIP3EnforcementHeight;
    if (!ParseInt32(vParams[0], &nDIP3ActivationHeight)) {
        throw std::runtime_error(strprintf("Invalid activation height (%s)", vParams[0]));
    }
    if (!ParseInt32(vParams[1], &nDIP3EnforcementHeight)) {
        throw std::runtime_error(strprintf("Invalid enforcement height (%s)", vParams[1]));
    }
    LogPrintf("Setting DIP3 parameters to activation=%ld, enforcement=%ld\n", nDIP3ActivationHeight, nDIP3EnforcementHeight);
    options.dip3_parameters = CChainParams::DIP3Parameters{nDIP3ActivationHeight, nDIP3EnforcementHeight};
}

static void ReadRegTestBudgetArgs(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    if (!args.IsArgSet("-budgetparams")) return;

    std::string strParams = args.GetArg("-budgetparams", "");
    std::vector<std::string> vParams = SplitString(strParams, ':');
    if (vParams.size() != 3) {
        throw std::runtime_error("Budget parameters malformed, expecting <masternode>:<budget>:<superblock>");
    }
    int nMasternodePaymentsStartBlock, nBudgetPaymentsStartBlock, nSuperblockStartBlock;
    if (!ParseInt32(vParams[0], &nMasternodePaymentsStartBlock)) {
        throw std::runtime_error(strprintf("Invalid masternode start height (%s)", vParams[0]));
    }
    if (!ParseInt32(vParams[1], &nBudgetPaymentsStartBlock)) {
        throw std::runtime_error(strprintf("Invalid budget start block (%s)", vParams[1]));
    }
    if (!ParseInt32(vParams[2], &nSuperblockStartBlock)) {
        throw std::runtime_error(strprintf("Invalid superblock start height (%s)", vParams[2]));
    }
    LogPrintf("Setting budget parameters to masternode=%ld, budget=%ld, superblock=%ld\n", nMasternodePaymentsStartBlock, nBudgetPaymentsStartBlock, nSuperblockStartBlock);
    options.budget_parameters = CChainParams::BudgetParameters{nMasternodePaymentsStartBlock, nBudgetPaymentsStartBlock, nSuperblockStartBlock};
}

static void ReadRegTestLLMQTestArgs(const ArgsManager& args, CChainParams::RegTestOptions& options, const Consensus::LLMQType llmqType)
{
    assert(llmqType == Consensus::LLMQType::LLMQ_TEST || llmqType == Consensus::LLMQType::LLMQ_TEST_INSTANTSEND || llmqType == Consensus::LLMQType::LLMQ_TEST_PLATFORM);

    std::string cmd_param{"-llmqtestparams"}, llmq_name{"LLMQ_TEST"};
    if (llmqType == Consensus::LLMQType::LLMQ_TEST_INSTANTSEND) {
        cmd_param = "-llmqtestinstantsendparams";
        llmq_name = "LLMQ_TEST_INSTANTSEND";
    }
    if (llmqType == Consensus::LLMQType::LLMQ_TEST_PLATFORM) {
        cmd_param = "-llmqtestplatformparams";
        llmq_name = "LLMQ_TEST_PLATFORM";
    }

    if (!args.IsArgSet(cmd_param)) return;

    std::string strParams = args.GetArg(cmd_param, "");
    std::vector<std::string> vParams = SplitString(strParams, ':');
    if (vParams.size() != 2) {
        throw std::runtime_error(strprintf("%s parameters malformed, expecting <size>:<threshold>", llmq_name));
    }
    int size, threshold;
    if (!ParseInt32(vParams[0], &size)) {
        throw std::runtime_error(strprintf("Invalid %s size (%s)", llmq_name, vParams[0]));
    }
    if (!ParseInt32(vParams[1], &threshold)) {
        throw std::runtime_error(strprintf("Invalid %s threshold (%s)", llmq_name, vParams[1]));
    }
    if (size > Consensus::MAX_LLMQ_SIZE) {
        throw std::runtime_error(strprintf("Invalid %s size (%d), must not exceed the maximum supported quorum size (%d)",
                                           llmq_name, size, Consensus::MAX_LLMQ_SIZE));
    }
    LogPrintf("Setting %s parameters to size=%ld, threshold=%ld\n", llmq_name, size, threshold);
    options.llmq_test_parameters[llmqType] = CChainParams::LLMQParameters{size, threshold};
}

static void ReadRegTestLLMQInstantSendDIP0024Args(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    if (!args.IsArgSet("-llmqtestinstantsenddip0024")) return;

    options.llmq_dip0024_instantsend = args.GetArg("-llmqtestinstantsenddip0024", "");
}

static void ReadBls24Args(const ArgsManager& args, CChainParams::Bls24Options& options)
{
    if (args.IsArgSet("-bls24activationheight")) {
        options.activation_height = args.GetIntArg("-bls24activationheight", 0);
    }
    if (args.IsArgSet("-bls24switchdelay")) {
        options.switch_delay = args.GetIntArg("-bls24switchdelay", 0);
    }
    if (args.IsArgSet("-bls24minkeypercent")) {
        options.min_key_percent = args.GetIntArg("-bls24minkeypercent", 0);
    }
    if (args.IsArgSet("-llmqchainlocksbls24")) {
        options.llmq_chainlocks = args.GetArg("-llmqchainlocksbls24", "");
    }
    if (args.IsArgSet("-llmqinstantsenddip0024bls24")) {
        options.llmq_dip0024_instantsend = args.GetArg("-llmqinstantsenddip0024bls24", "");
    }
    if (args.IsArgSet("-llmqplatformbls24")) {
        options.llmq_platform = args.GetArg("-llmqplatformbls24", "");
    }
    if (args.IsArgSet("-llmqmnhfbls24")) {
        options.llmq_mnhf = args.GetArg("-llmqmnhfbls24", "");
    }
    options.dkg_pose = args.GetArgs("-bls24dkgpose");
    options.signalled = args.GetBoolArg("-bls24signalled", false);
}

static void ReadRegTestAssumeutxoArgs(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    for (const std::string& arg : args.GetArgs("-assumeutxodata")) {
        const std::vector<std::string> fields{SplitString(arg, ':')};
        const auto valid_hash = [](const std::string& value) {
            return value.size() == uint256::size() * 2 && IsHex(value) && !uint256S(value).IsNull();
        };
        int32_t height;
        uint32_t n_chain_tx;
        if (fields.size() != 5 || !ParseInt32(fields[0], &height) || height <= 0 || !valid_hash(fields[1]) ||
            !valid_hash(fields[2]) || !ParseUInt32(fields[3], &n_chain_tx) || n_chain_tx == 0 ||
            !valid_hash(fields[4])) {
            throw std::runtime_error(strprintf(
                "Invalid value (%s) for -assumeutxodata=<height>:<hash_serialized>:<evo_hash>:<nchaintx>:<blockhash>",
                arg));
        }
        options.assumeutxo_data.emplace_back(height, AssumeutxoData{
                                                         .hash_serialized = AssumeutxoHash{uint256S(fields[1])},
                                                         .evo_hash = EvoSnapshotHash{uint256S(fields[2])},
                                                         .nChainTx = n_chain_tx,
                                                         .blockhash = uint256S(fields[4]),
                                                     });
    }
}

void ReadRegTestArgs(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    if (auto value = args.GetBoolArg("-fastprune")) options.fastprune = *value;

    ReadRegTestActivationArgs(args, options);
    ReadPQArgs(args, options.pq);
    ReadRegTestDIP3Args(args, options);
    ReadRegTestBudgetArgs(args, options);
    ReadRegTestLLMQTestArgs(args, options, Consensus::LLMQType::LLMQ_TEST);
    ReadRegTestLLMQTestArgs(args, options, Consensus::LLMQType::LLMQ_TEST_INSTANTSEND);
    ReadRegTestLLMQTestArgs(args, options, Consensus::LLMQType::LLMQ_TEST_PLATFORM);
    ReadRegTestLLMQInstantSendDIP0024Args(args, options);
    ReadPQCLArgs(args, options.pqcl);
    ReadBls24Args(args, options.bls24);
    if (const auto arg{args.GetArg("-testcheckpoint")}) {
        const auto parts{SplitString(*arg, ':')};
        const auto height{parts.size() == 2 ? ToIntegral<int>(parts[0]) : std::nullopt};
        if (!height || *height < 1 || !IsHex(parts[1]) || parts[1].size() != 64) {
            throw std::runtime_error(strprintf("Invalid format (%s) for -testcheckpoint=<height>:<hash>.", *arg));
        }
        options.checkpoint = {*height, uint256S(parts[1])};
    }
    ReadPQMNArgs(args, options.pqmn);
    ReadAdaptiveBlockSizeArgs(args, options.adaptive_blocksize);
    ReadRegTestAssumeutxoArgs(args, options);
}

static void ReadDevNetSubsidyAndDiffArgs(const ArgsManager& args, CChainParams::DevNetOptions& options)
{
    if (args.IsArgSet("-minimumdifficultyblocks")) {
        options.minimum_difficulty_blocks = args.GetIntArg("-minimumdifficultyblocks", 0);
        LogPrintf("Setting minimumdifficultyblocks=%ld\n", *options.minimum_difficulty_blocks);
    }
    if (args.IsArgSet("-highsubsidyblocks")) {
        options.high_subsidy_blocks = args.GetIntArg("-highsubsidyblocks", 0);
        LogPrintf("Setting highsubsidyblocks=%ld\n", *options.high_subsidy_blocks);
    }
    if (args.IsArgSet("-highsubsidyfactor")) {
        options.high_subsidy_factor = args.GetIntArg("-highsubsidyfactor", 1);
        LogPrintf("Setting highsubsidyfactor=%ld\n", *options.high_subsidy_factor);
    }
}

static void ReadDevNetPowTargetSpacingArgs(const ArgsManager& args, CChainParams::DevNetOptions& options)
{
    if (!args.IsArgSet("-powtargetspacing")) return;

    std::string strPowTargetSpacing = args.GetArg("-powtargetspacing", "");

    int64_t powTargetSpacing;
    if (!ParseInt64(strPowTargetSpacing, &powTargetSpacing)) {
        throw std::runtime_error(strprintf("Invalid parsing of powTargetSpacing (%s)", strPowTargetSpacing));
    }

    if (powTargetSpacing < 1) {
        throw std::runtime_error(strprintf("Invalid value of powTargetSpacing (%s)", strPowTargetSpacing));
    }

    LogPrintf("Setting powTargetSpacing to %ld\n", powTargetSpacing);
    options.pow_target_spacing = powTargetSpacing;
}

static void ReadDevNetLLMQDevnetParamsArgs(const ArgsManager& args, CChainParams::DevNetOptions& options)
{
    if (!args.IsArgSet("-llmqdevnetparams")) return;

    std::string strParams = args.GetArg("-llmqdevnetparams", "");
    std::vector<std::string> vParams = SplitString(strParams, ':');
    if (vParams.size() != 2) {
        throw std::runtime_error("LLMQ_DEVNET parameters malformed, expecting <size>:<threshold>");
    }
    int size, threshold;
    if (!ParseInt32(vParams[0], &size)) {
        throw std::runtime_error(strprintf("Invalid LLMQ_DEVNET size (%s)", vParams[0]));
    }
    if (!ParseInt32(vParams[1], &threshold)) {
        throw std::runtime_error(strprintf("Invalid LLMQ_DEVNET threshold (%s)", vParams[1]));
    }
    if (size > Consensus::MAX_LLMQ_SIZE) {
        throw std::runtime_error(strprintf("Invalid LLMQ_DEVNET size (%d), must not exceed the maximum supported quorum size (%d)",
                                           size, Consensus::MAX_LLMQ_SIZE));
    }
    LogPrintf("Setting LLMQ_DEVNET parameters to size=%ld, threshold=%ld\n", size, threshold);
    options.llmq_devnet_parameters = CChainParams::LLMQParameters{size, threshold};
}

void ReadDevNetArgs(const ArgsManager& args, CChainParams::DevNetOptions& options)
{
    options.name = args.GetDevNetName();

    ReadDevNetSubsidyAndDiffArgs(args, options);
    if (args.IsArgSet("-llmqchainlocks")) {
        options.llmq_chainlocks = args.GetArg("-llmqchainlocks", "");
    }
    if (args.IsArgSet("-llmqinstantsenddip0024")) {
        options.llmq_dip0024_instantsend = args.GetArg("-llmqinstantsenddip0024", "");
    }
    if (args.IsArgSet("-llmqplatform")) {
        options.llmq_platform = args.GetArg("-llmqplatform", "");
    }
    if (args.IsArgSet("-llmqmnhf")) {
        options.llmq_mnhf = args.GetArg("-llmqmnhf", "");
    }
    ReadDevNetLLMQDevnetParamsArgs(args, options);
    ReadDevNetPowTargetSpacingArgs(args, options);
    if (args.IsArgSet("-ehfactivequorumheight")) {
        const auto height{args.GetIntArg("-ehfactivequorumheight", 0)};
        if (height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%d) for -ehfactivequorumheight", height));
        }
        options.ehf_active_quorum_height = static_cast<int>(height);
        LogPrintf("Setting ehf_active_quorum activation height to %d\n", height);
    }
    ReadPQArgs(args, options.pq);
    // On a devnet -vbparams sets the pqcl deployment and nothing else: for every other
    // deployment it is not read there, as it never was.
    ReadVersionBitsArgs(args, options.version_bits_parameters, "pqcl");
    ReadPQCLArgs(args, options.pqcl);
    ReadBls24Args(args, options.bls24);
    ReadPQMNArgs(args, options.pqmn);
    ReadAdaptiveBlockSizeArgs(args, options.adaptive_blocksize);
}

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams &Params() {
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainType chain)
{
    switch (chain) {
    case ChainType::MAIN:
        return CChainParams::Main();
    case ChainType::TESTNET:
        return CChainParams::TestNet();
    case ChainType::DEVNET: {
        auto opts = CChainParams::DevNetOptions{};
        ReadDevNetArgs(args, opts);
        return CChainParams::DevNet(opts);
    }
    case ChainType::REGTEST: {
        auto opts = CChainParams::RegTestOptions{};
        ReadRegTestArgs(args, opts);
        return CChainParams::RegTest(opts);
    }
    }
    assert(false);
}

void SelectParams(const ChainType chain)
{
    SelectBaseParams(chain);
    globalChainParams = CreateChainParams(gArgs, chain);
    SetPQOutputsKnown(globalChainParams->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE);
    bls24::SetEnabled(globalChainParams->GetConsensus().HasBls24Quorums());
}

void SetupChainParamsOptions(ArgsManager& argsman)
{
    SetupChainParamsBaseOptions(argsman);

    argsman.AddArg("-bls24activationheight=<n>", "Activate the bls24 deployment, with which quorums on BLS24-509 start to form, at this height, without signalling. Without it the deployment never starts. (devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-bls24signalled", "Have miners signal for the bls24 deployment instead of activating it at a height: the states of a deployment that is defined, started and locked in, with the start time, timeout, least activation height, window and threshold of -vbparams=bls24:... (regtest only, for tests)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-bls24switchdelay=<n>", "Least number of blocks between the activation of the bls24 deployment and the first block that may decide the switch of ChainLocks, InstantSend, EHF signals and asset unlocks to the quorums on BLS24-509. The switch is decided at the first multiple of 24 blocks from there at which enough masternodes hold a key on BLS24-509 and every role has its quorums, and takes place 24 blocks later. (default: 144 on devnet, 120 on regtest; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-bls24minkeypercent=<n>", "Share of the valid masternodes, in percent, that must have registered an operator key on BLS24-509 before a quorum on that curve forms and before the switch is decided (default: 80; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-bls24dkgpose=<quorum name>:<height|+blocks>", "The height from which a mined commitment of this quorum type on BLS24-509 PoSe-penalises the members it leaves out, a negative height for never, or +<blocks> for that many blocks after the switch that the chain decides. Whatever the height, such a commitment penalises no one before the quorums on BLS24-509 sign. May be given for several types. (default: from the start for the devnet and regtest types, never for the others; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqchainlocksbls24=<quorum name>", "The quorum on BLS24-509 that takes over ChainLocks, or \"none\" to keep them on BLS12-381. (default: llmq_devnet_bls24 on devnet, llmq_test_bls24 on regtest; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqinstantsenddip0024bls24=<quorum name>", "The quorum on BLS24-509 that takes over InstantSend, or \"none\". (default: llmq_devnet_dip0024_bls24 on devnet, llmq_test_dip0024_bls24 on regtest; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqmnhfbls24=<quorum name>", "The quorum on BLS24-509 that takes over EHF signals, or \"none\". (default: llmq_devnet_bls24 on devnet, llmq_test_bls24 on regtest; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqplatformbls24=<quorum name>", "The quorum on BLS24-509 that takes over Platform, or \"none\". (default: llmq_devnet_platform_bls24 on devnet, llmq_test_platform_bls24 on regtest; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-assumeutxodata=<height>:<hash_serialized>:<evo_hash>:<nchaintx>:<blockhash>", "Add an exact AssumeUTXO snapshot authorization (regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-budgetparams=<masternode>:<budget>:<superblock>", "Override masternode, budget and superblock start heights (regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-dip3params=<activation>:<enforcement>", "Override DIP3 activation and enforcement heights (regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-adaptiveblocksize=<height>[:<ceiling>[:<gammareciprocal>[:<thetareciprocal>]]]", "Put the block size limit that follows demand in force from this block height, optionally with another ceiling in bytes and other reciprocals of the per-block rates of its control value and its buffer (default: never; devnet and regtest only)", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-highsubsidyblocks=<n>", "The number of blocks with a higher than normal subsidy to mine at the start of a chain. Block after that height will have fixed subsidy base. (default: 0, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-highsubsidyfactor=<n>", "The factor to multiply the normal block subsidy by while in the highsubsidyblocks window of a chain (default: 1, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqchainlocks=<quorum name>", "Override the default LLMQ type used for ChainLocks. Allows using ChainLocks with smaller LLMQs. (default: llmq_devnet, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqdevnetparams=<size>:<threshold>", "Override the default LLMQ size for the LLMQ_DEVNET quorum (devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqinstantsenddip0024=<quorum name>", "Override the default LLMQ type used for InstantSendDIP0024. (default: llmq_devnet_dip0024, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqvbparams=<deployment>:<start>:<end>:<min_activation_height>:<window>:<threshold>", "Set the version bits parameters of a post-quantum deployment, pq or pq_lockdown, which is otherwise never active. Activation is by miner signalling alone. (devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqmnpayoutswithretirement", "Whether masternode payout scripts may be post-quantum outputs from the moment a retirement of ECDSA-only spending is foreseen, whatever -pqmnpayoutheight says (default: 1; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqretirementgrace=<n>", "Blocks between a tripwire proof or miner lockdown and ECDSA-only spends becoming invalid (default: 576 on devnet, 100 on regtest; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqtesttripwirekey=<hex>", "Replace the post-quantum tripwire key, whose private key nobody has, with the given compressed secp256k1 public key, to rehearse a break of ECDSA (devnet and regtest only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqmnpayoutheight=<n>", "Height from which masternode payout scripts may be post-quantum outputs (default: never; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqplatform=<quorum name>", "Override the default LLMQ type used for Platform. (default: llmq_devnet_platform, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqmnhf=<quorum name>", "Override the default LLMQ type used for EHF. (default: llmq_devnet, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqtestinstantsenddip0024=<quorum name>", "Override the default LLMQ type used for InstantSendDIP0024. Used mainly to test Platform. (default: llmq_test_dip0024, regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqtestinstantsendparams=<size>:<threshold>", "Override the default LLMQ size for the LLMQ_TEST_INSTANTSEND quorums (default: 3:2, regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqtestparams=<size>:<threshold>", "Override the default LLMQ size for the LLMQ_TEST quorum (default: 3:2, regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-llmqtestplatformparams=<size>:<threshold>", "Override the default LLMQ size for the LLMQ_TEST_PLATFORM quorum (default: 3:2, regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-minimumdifficultyblocks=<n>", "The number of blocks that can be mined with the minimum difficulty at the start of a chain (default: 0, devnet-only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-ehfactivequorumheight=<n>", "Activation height of ehf_active_quorum: from it, an EHF signal must be signed by a recent quorum (devnet-only)", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqclparams=<scheme>:<size>:<threshold>:<cycle>(:<enforce_height>(:<freeze_height>(:<contest_window>(:<registration_lead>))))", "Set the signature scheme (mldsa65 or xmss) and the quorum of ChainLock certificates, the block height from which certificates are enforced and the block height at which attestation key registration is frozen (-1: never, the default; enforcement is reached only if the pqcl deployment is active by then), how many blocks before the freeze a key change voids its slot (default: 0), and how many blocks the activation must lie before the freeze and its contest window for the freeze to be reached (default: 24 on a devnet, 8 on regtest). With -pqclactivationheight an enforcement height fewer than that many blocks above the activation is refused. (devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqclregschemes=<scheme>(,<scheme>)", "The signature schemes of which a masternode may register an attestation key: mldsa65, xmss or both (default: both). The scheme of -pqclparams must be among them. Consensus, and not to be changed on a chain that has keys. (devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqclactivationheight=<n>", "Activate the pqcl deployment at this block height instead of by its version bit. (devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqclplatformparams=<size>:<threshold>:<cycle>", "Set the attestation quorum of the Platform type. (devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqmnactivationheight=<n>", "Activate the pqmn deployment (lattice masternode keys and the predefined withdrawal address of a collateral) at this block height instead of by its version bit (default: -1, never; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqmnregheight=<n>", "The block height from which a masternode registration must carry lattice keys (default: -1, never; devnet and regtest only)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqmndeadlineheight=<n>",
                   "The block height at which masternodes without lattice keys are banned. From one life of the "
                   "chain's longest-lived quorum before it they are selected for no new quorum, and the registration "
                   "height must not lie after that (default: -1, never; devnet and regtest only)",
                   ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pqmnmnauthgrace=<n>",
                   "The number of blocks after a masternode's operator lattice key is mined for which the masternode "
                   "still authenticates to its peers with its BLS key alone (default: 576; devnet and regtest only)",
                   ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-powtargetspacing=<n>", "Override the default PowTargetSpacing value in seconds (default: 2.5 minutes, devnet-only)", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-testcheckpoint=<height>:<hash>", "A checkpoint of the chain at this block, as a release has for the blocks before it. (regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-testactivationheight=name@height.", "Set the activation height of 'name' (bip147, bip34, dersig, cltv, csv, brr, dip0001, dip0008, dip0024, v19, v20, mn_rr, ipv4_optional, ehf_active_quorum). (regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-vbparams=<deployment>:<start>:<end>(:min_activation_height(:<window>:<threshold/thresholdstart>(:<thresholdmin>:<falloffcoeff>:<mnactivation>)))",
                 "Use given start/end times and min_activation_height for specified version bits deployment (devnet and regtest only). "
                 "Specifying window, threshold/thresholdstart, thresholdmin, falloffcoeff and mnactivation is optional.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
}
