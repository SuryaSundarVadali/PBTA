import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  Contract,
  ContractFactory,
  JsonRpcProvider,
  Wallet,
  ZeroHash,
  getCreateAddress,
  id,
} from 'ethers';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const besuDir = path.resolve(here, '..');
const repoRoot = path.resolve(besuDir, '..');
const contractsDir = path.join(repoRoot, 'contracts');
const rpcUrl = process.env.BESU_RPC_URL ?? 'http://127.0.0.1:8545';
const expectedChainId = BigInt(process.env.BESU_CHAIN_ID ?? '20261205');
const requestedAmount = BigInt(process.env.PBTA_REQUESTED_AMOUNT ?? '1000000000');
const maxTotalRisk = BigInt(process.env.PBTA_MAX_TOTAL_RISK ?? '100');

// Public, well-known Anvil development key. Only use on the isolated local QBFT chain.
const LOCAL_ONLY_PRIVATE_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const EXPECTED_LOCAL_ADDRESS = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const TX_OVERRIDES = {
  gasLimit: 12_000_000n,
  maxFeePerGas: 3_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
};

function artifact(relativePath) {
  const fullPath = path.join(contractsDir, 'out', relativePath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Missing Foundry artifact ${fullPath}; run forge build first.`);
  }
  const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  const bytecode = parsed.bytecode?.object;
  if (!bytecode || bytecode === '0x') {
    throw new Error(`Artifact ${fullPath} has no deployable bytecode.`);
  }
  return {
    abi: parsed.abi,
    bytecode: bytecode.startsWith('0x') ? bytecode : `0x${bytecode}`,
  };
}

async function waitForQbft(provider) {
  const deadline = Date.now() + 120_000;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const validators = await provider.send('qbft_getValidatorsByBlockNumber', ['latest']);
      const peers = BigInt(await provider.send('net_peerCount', []));
      const block = BigInt(await provider.send('eth_blockNumber', []));
      if (Array.isArray(validators) && validators.length === 4 && peers >= 3n && block > 0n) {
        return { validators, peers, block };
      }
      lastError = new Error(`validators=${validators?.length ?? 'unknown'}, peers=${peers}, block=${block}`);
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
  throw new Error(`Besu QBFT did not become ready: ${lastError?.message ?? 'timeout'}`);
}

function modexpWord(value) {
  return BigInt(value).toString(16).padStart(64, '0');
}

async function verifyModexpPrecompile(provider) {
  const input = `0x${modexpWord(32)}${modexpWord(32)}${modexpWord(32)}${modexpWord(2)}${modexpWord(5)}${modexpWord(13)}`;
  const result = await provider.call({
    to: '0x0000000000000000000000000000000000000005',
    data: input,
  });
  assert.equal(BigInt(result), 6n, 'Besu MODEXP precompile returned the wrong result');
}

function runScript(scriptPath, args, env) {
  console.log(`\n========== ${path.basename(scriptPath)} ==========`);
  execFileSync('bash', [scriptPath, ...args], {
    cwd: repoRoot,
    env,
    stdio: 'inherit',
  });
}


function assertFreshNvExtendIndex(index, label, env) {
  try {
    execFileSync('tpm2_nvread', ['-C', 'o', '-s', '32', '-o', '/dev/null', index], {
      encoding: 'utf8',
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    throw new Error(`${label} TPM NV index ${index} is already initialized; refusing to attach a new database`);
  } catch (error) {
    if (String(error.message).includes('already initialized')) throw error;
    const diagnostic = [error.stdout, error.stderr, error.message]
      .map((part) => (Buffer.isBuffer(part) ? part.toString('utf8') : String(part ?? '')))
      .join('\n')
      .toLowerCase();
    if (
      !diagnostic.includes('0x0000014a') &&
      !diagnostic.includes('0x14a') &&
      !diagnostic.includes('tpm_rc_nv_uninitialized') &&
      !diagnostic.includes('used before being initialized')
    ) {
      throw new Error(`Could not establish that ${label} TPM NV index ${index} is fresh: ${diagnostic}`);
    }
  }
}

function anchorIndexEnv() {
  const defaults = {
    PBTA_M9_RECEIPT_NV_P0: '0x01500020',
    PBTA_M9_NONCE_NV_P0: '0x01500021',
    PBTA_M9_DKG_NV_P0: '0x01500022',
    PBTA_M9_RECEIPT_NV_P1: '0x01500023',
    PBTA_M9_NONCE_NV_P1: '0x01500024',
    PBTA_M9_DKG_NV_P1: '0x01500025',
    PBTA_M9_RECEIPT_NV_P2: '0x01500026',
    PBTA_M9_NONCE_NV_P2: '0x01500027',
    PBTA_M9_DKG_NV_P2: '0x01500028',
  };
  const values = Object.fromEntries(
    Object.entries(defaults).map(([name, fallback]) => [name, process.env[name] ?? fallback]),
  );
  const normalized = Object.values(values).map((value) => value.toLowerCase());
  if (new Set(normalized).size !== 9) {
    throw new Error('All nine participant TPM NV indices must be distinct on this shared swtpm instance.');
  }
  for (const [name, value] of Object.entries(values)) {
    if (!/^0x[0-9a-fA-F]{8}$/.test(value)) throw new Error(`${name} is not an eight-digit TPM NV handle`);
    const handle = Number.parseInt(value.slice(2), 16);
    if (handle < 0x01000000 || handle > 0x01ffffff) throw new Error(`${name} is outside the TPM NV index range`);
  }
  return values;
}

async function main() {
  if (!process.env.TPM2TOOLS_TCTI) {
    throw new Error('TPM2TOOLS_TCTI is not set. Start swtpm and export TPM2TOOLS_TCTI=swtpm:port=2321.');
  }
  assert.ok(requestedAmount > 0n, 'PBTA_REQUESTED_AMOUNT must be positive');

  const pkiRoot = process.env.PBTA_M9_PKI_ROOT ??
    path.join(os.homedir(), '.local', 'state', 'pbta', 'm9-dev-pki-mpspdz');
  const keyDir = process.env.PBTA_M9_KEY_DIR ??
    path.join(os.homedir(), '.local', 'state', 'pbta', 'm9-dkg', 'keys');
  const mpSpdzRoot = process.env.MP_SPDZ_ROOT ?? path.join(repoRoot, 'mpc', 'vendor', 'MP-SPDZ');
  const baseHomesRoot = process.env.PBTA_M9_HOMES_ROOT ??
    path.join(os.homedir(), '.local', 'state', 'pbta', 'm9-mp-spdz-homes-mpspdz');
  const indexEnv = anchorIndexEnv();
  const runId = new Date().toISOString().replace(/[-:.TZ]/g, '') + `-${process.pid}`;
  const runRoot = path.join(os.homedir(), '.local', 'state', 'pbta', 'm9-besu-anchored', runId);
  fs.mkdirSync(runRoot, { recursive: true, mode: 0o700 });
  fs.chmodSync(runRoot, 0o700);

  const provider = new JsonRpcProvider(rpcUrl);
  try {
    const network = await provider.getNetwork();
    assert.equal(network.chainId, expectedChainId, `wrong Besu chain ID: ${network.chainId}`);
    const qbft = await waitForQbft(provider);
    await verifyModexpPrecompile(provider);
    console.log(`QBFT validators=${qbft.validators.length}, peers=${qbft.peers}, block=${qbft.block}`);
    console.log('MODEXP precompile 0x05: PASS');

    const wallet = new Wallet(LOCAL_ONLY_PRIVATE_KEY, provider);
    assert.equal(wallet.address.toLowerCase(), EXPECTED_LOCAL_ADDRESS.toLowerCase());
    const balance = await provider.getBalance(wallet.address);
    assert.ok(balance > 0n, `local development deployer ${wallet.address} is not funded on this Besu network`);

    const childBaseEnv = {
      ...process.env,
      ...indexEnv,
      PBTA_CHAIN_ID: network.chainId.toString(),
      PBTA_M9_REQUIRE_ANCHORS: '1',
    };

    // Define/validate all nine participant-local indices before sending any
    // chain transactions. Never overwrite or reset an existing TPM index.
    const provisionScript = path.join(repoRoot, 'mpc', 'scripts', 'provision-tpm2-anchors.sh');
    for (const party of ['0', '1', '2']) {
      runScript(provisionScript, [party], childBaseEnv);
    }
    for (const [name, index] of Object.entries(indexEnv)) {
      assertFreshNvExtendIndex(index, name, childBaseEnv);
    }
    console.log('All nine participant TPM NV Extend indices are defined and still uninitialized.');

    const targetArtifact = artifact('PBTAAmountTarget.sol/PBTAAmountTarget.json');
    const targetFactory = new ContractFactory(targetArtifact.abi, targetArtifact.bytecode, wallet);
    const target = await targetFactory.deploy(TX_OVERRIDES);
    await target.waitForDeployment();
    const targetAddress = await target.getAddress();

    // DKG binds the group to this predicted executor address. No transaction
    // from this deployment wallet is sent again until the executor is deployed.
    const nextNonce = await provider.getTransactionCount(wallet.address, 'pending');
    const predictedExecutorAddress = getCreateAddress({ from: wallet.address, nonce: nextNonce });
    console.log(`Amount target: ${targetAddress}`);
    console.log(`Predicted PBTAExecutor: ${predictedExecutorAddress}`);
    childBaseEnv.PBTA_EXECUTOR = predictedExecutorAddress;

    const dkgRunRoot = path.join(runRoot, 'dkg');
    const signRunsRoot = path.join(runRoot, 'signing');
    const homesRoot = path.join(runRoot, 'mp-spdz-homes');
    const fixturePath = path.join(runRoot, 'public-signature-fixture.json');

    runScript(
      path.join(repoRoot, 'mpc', 'scripts', 'run-local-anchored-dkg-3party.sh'),
      [pkiRoot, keyDir, process.env.PBTA_M9_DKG_BASE_PORT ?? '39210', dkgRunRoot],
      childBaseEnv,
    );

    const signingEnv = {
      ...childBaseEnv,
      PBTA_TARGET: targetAddress,
      PBTA_REQUESTED_AMOUNT: requestedAmount.toString(),
      PBTA_MAX_TOTAL_RISK: maxTotalRisk.toString(),
      PBTA_M9_BESU_FIXTURE_PATH: fixturePath,
    };
    runScript(
      path.join(repoRoot, 'mpc', 'scripts', 'run-local-anchored-distributed-frost-signing.sh'),
      [dkgRunRoot, pkiRoot, keyDir, mpSpdzRoot, homesRoot, signRunsRoot],
      signingEnv,
    );

    if (!fs.existsSync(fixturePath)) {
      throw new Error(`distributed FROST signer did not produce the public Besu fixture: ${fixturePath}`);
    }
    const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
    assert.equal(fixture.mpcAccepted, true, 'fixture is not bound to an accepted MPC decision');
    assert.equal(fixture.frostSignerCount, 2, 'fixture is not a 2-of-3 FROST signature');
    assert.equal(fixture.executorAddress.toLowerCase(), predictedExecutorAddress.toLowerCase());
    assert.equal(fixture.targetAddress.toLowerCase(), targetAddress.toLowerCase());
    assert.equal(fixture.authorization.executorContract.toLowerCase(), predictedExecutorAddress.toLowerCase());
    assert.equal(fixture.action.target.toLowerCase(), targetAddress.toLowerCase());
    assert.equal(fixture.action.data.slice(0, 10).toLowerCase(), id('execute(uint64)').slice(0, 10).toLowerCase());

    const executorArtifact = artifact('PBTAExecutor.sol/PBTAExecutor.json');
    const executorFactory = new ContractFactory(executorArtifact.abi, executorArtifact.bytecode, wallet);
    const executor = await executorFactory.deploy(
      fixture.groupKeyId,
      BigInt(fixture.epoch),
      BigInt(fixture.publicKeyX),
      BigInt(fixture.publicKeyY),
      [targetAddress],
      [id('execute(uint64)').slice(0, 10)],
      TX_OVERRIDES,
    );
    await executor.waitForDeployment();
    const executorAddress = await executor.getAddress();
    assert.equal(executorAddress.toLowerCase(), predictedExecutorAddress.toLowerCase());

    const rosterHash = await executor.computeRosterHash(fixture.participantIds);
    assert.equal(rosterHash.toLowerCase(), fixture.rosterHash.toLowerCase());
    const onChainGroupId = await executor.computeGroupKeyId(
      fixture.ceremonyId,
      ZeroHash,
      BigInt(fixture.epoch),
      BigInt(fixture.threshold),
      BigInt(fixture.participantCount),
      fixture.rosterHash,
      fixture.transcriptHash,
      BigInt(fixture.publicKeyX),
      BigInt(fixture.publicKeyY),
    );
    assert.equal(onChainGroupId.toLowerCase(), fixture.groupKeyId.toLowerCase());
    assert.equal((await executor.activeGroupKeyId()).toLowerCase(), fixture.groupKeyId.toLowerCase());

    const validatedDigest = await executor.validateAuthorizationWithSignature.staticCall(
      fixture.authorization,
      fixture.action,
      fixture.workflowInstanceId,
      fixture.stepCount,
      fixture.workflowProof,
      fixture.signature,
      { gasLimit: TX_OVERRIDES.gasLimit },
    );
    assert.equal(validatedDigest.toLowerCase(), fixture.authorizationDigest.toLowerCase());

    const tx = await executor.executeAuthorization(
      fixture.authorization,
      fixture.action,
      fixture.workflowInstanceId,
      fixture.stepCount,
      fixture.workflowProof,
      fixture.signature,
      TX_OVERRIDES,
    );
    const receipt = await tx.wait();
    assert.ok(receipt && receipt.status === 1, 'anchored M9 Besu execution transaction failed');

    const targetRead = new Contract(targetAddress, targetArtifact.abi, provider);
    assert.equal(await targetRead.totalExecuted(), requestedAmount);
    assert.equal(await targetRead.lastAmount(), requestedAmount);
    assert.equal(await targetRead.executionCount(), 1n);
    assert.equal((await targetRead.lastCaller()).toLowerCase(), executorAddress.toLowerCase());
    assert.equal(await executor.executedAuthorization(fixture.authorizationDigest), true);
    assert.equal(await executor.executedWorkflowStep(fixture.authorization.workflowRoot, 0), true);

    const workflowState = await executor.workflowStates(fixture.authorization.workflowRoot);
    assert.equal(workflowState[1], 1n);
    assert.equal(workflowState[2], 1n);
    assert.equal(workflowState[3], true);

    let replayRejected = false;
    try {
      await executor.executeAuthorization.staticCall(
        fixture.authorization,
        fixture.action,
        fixture.workflowInstanceId,
        fixture.stepCount,
        fixture.workflowProof,
        fixture.signature,
        { gasLimit: TX_OVERRIDES.gasLimit },
      );
    } catch {
      replayRejected = true;
    }
    assert.equal(replayRejected, true, 'replay attempt was not rejected');

    console.log('\nBESU PBTA M9 ANCHORED END-TO-END: PASS');
    console.log(`  run root:       ${runRoot}`);
    console.log(`  chain ID:       ${network.chainId}`);
    console.log(`  executor:       ${executorAddress}`);
    console.log(`  target:         ${targetAddress}`);
    console.log(`  group key ID:   ${fixture.groupKeyId}`);
    console.log(`  auth digest:    ${fixture.authorizationDigest}`);
    console.log(`  transaction:    ${receipt.hash}`);
    console.log(`  block:          ${receipt.blockNumber}`);
    console.log(`  total executed: ${await targetRead.totalExecuted()}`);
    console.log('  workflow:       nextStepIndex=1, stateVersion=1');
    console.log('  replay:         rejected');
    console.log('  anchors:        swtpm development simulator; same-host only');
  } finally {
    await provider.destroy();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
