//! Transfers of Shielded Bitcoin's study as the leaves of the library's aggregation
//! example (recursive_aggregation.rs at 3a69ba6, adapted: the leaf circuit and its
//! tables, distinct leaves, one field, FRI only). Backs docs/POST-QUANTUM.md §4.0i.
//! The root proof says that every leaf proof verifies; it does NOT yet carry the
//! leaves' public inputs, so it is a measurement of size and time, not a batch proof.
//!
//! Original header: N-to-1 proof aggregation example (N-ary tree, binary by default).
//!
//! Builds a full aggregation tree over one shared base proof:
//! 1. **Leaves**: a dummy circuit (a single constant) proved once with batch
//!    STARK and placed at all `arity^depth` leaf positions.
//! 2. **Levels 1..depth**: `arity`-to-1 aggregation up the tree until a
//!    single root proof remains.
//!
//! `arity` is `--aggregation-arity` (default 2), and `depth` is
//! `--num-recursive-layers` (default 1).
//!
//! ## What this proves
//!
//! The root proof attests that every leaf proof in the tree is valid.  An
//! aggregation circuit depends only on the shape of its input proofs, never
//! on their values, and each input gets its own witness slots, so verifying
//! one shared leaf `arity` times builds the same circuit as verifying
//! `arity` distinct leaves.
//!
//! ## Usage
//!
//! ```bash
//! # 2 base proofs, 1 aggregation level (default)
//! cargo run --release --example recursive_aggregation -- --field koala-bear
//!
//! # 7 proofs verified inside one aggregation circuit
//! cargo run --release --example recursive_aggregation -- --aggregation-arity 7
//!
//! # KoalaBear with quintic challenge extension (D = 5)
//! cargo run --release --example recursive_aggregation -- --field koala-bear --quintic
//!
//! # WHIR with the same dummy circuit leaves
//! cargo run --release --example recursive_aggregation -- --pcs whir --num-recursive-layers 2
//!
//! # 4 base proofs, 2 aggregation levels, custom FRI parameters
//! cargo run --release --example recursive_aggregation -- \
//!     --field koala-bear \
//!     --num-recursive-layers 2 \
//!     --log-blowup 3 \
//!     --max-log-arity 4 \
//!     --log-final-poly-len 5 \
//!     --query-pow-bits 16
//! ```

#[cfg(test)]
mod aggregation_cli_tests {
    use super::*;

    #[test]
    fn accepts_non_binary_aggregation_with_existing_options() {
        let args = Args::try_parse_from([
            "recursive_aggregation",
            "--aggregation-arity",
            "3",
            "--num-recursive-layers",
            "2",
            "--field",
            "koala-bear",
            "--pcs",
            "whir",
            "--quintic",
            "--alu-lanes",
            "4",
        ]);
        let args = args.unwrap();
        assert_eq!(
            checked_num_leaves(args.aggregation_arity, args.num_recursive_layers),
            Ok(9)
        );
    }

    #[test]
    fn rejects_aggregation_arity_below_two() {
        for arity in ["0", "1"] {
            assert!(
                Args::try_parse_from(["recursive_aggregation", "--aggregation-arity", arity,])
                    .is_err()
            );
        }
    }

    #[test]
    fn validates_tree_size_without_overflow() {
        assert_eq!(checked_num_leaves(2, 1), Ok(2));
        assert_eq!(checked_num_leaves(7, 1), Ok(7));
        assert!(checked_num_leaves(2, 0).is_err());
        assert!(checked_num_leaves(2, usize::BITS as usize).is_err());
        assert!(checked_num_leaves(usize::MAX, 2).is_err());
    }
}

#[macro_use]
mod common;

#[path = "common/n_to_one.rs"]
mod n_to_one;

use common::*;
use p3_batch_stark::ProverData;
use p3_circuit_prover::BatchStarkProof;
use p3_maybe_rayon::prelude::*;

#[derive(Parser, Debug)]
#[command(version, about = "N-to-1 proof aggregation example")]
struct Args {
    #[command(flatten)]
    pub pcs_options: PcsOptions,

    /// Number of proofs verified in each aggregation circuit (at least 2).
    #[arg(long, default_value_t = 2, value_parser = parse_aggregation_arity)]
    aggregation_arity: usize,

    /// Tree depth (total base proofs = aggregation_arity^tree_depth).
    #[arg(
        long,
        default_value_t = 1,
        help = "Tree depth (total base proofs = aggregation_arity^tree_depth)"
    )]
    num_recursive_layers: usize,

    #[arg(short, long, ignore_case = true, value_enum, default_value_t = FieldOption::KoalaBear)]
    pub field: FieldOption,

    /// Use quintic (D = 5) challenge extension (KoalaBear only).
    #[arg(long, default_value_t = false)]
    pub quintic: bool,

    /// Hash backing the recursive challenger/MMCS.
    #[arg(long, value_enum, ignore_case = true, default_value_t = HashOption::Poseidon2)]
    pub hash: HashOption,

    #[arg(
        long,
        default_value_t = 2,
        help = "Logarithmic blowup factor for the LDE"
    )]
    pub log_blowup: usize,

    /// Maximum log-arity allowed during FRI folding phases [default: 3, or 2 with `--zk` or
    /// `--hash poseidon1`]
    #[arg(long)]
    pub max_log_arity: Option<usize>,

    #[arg(long, default_value_t = 0, help = "Height of the Merkle cap to open")]
    pub cap_height: usize,

    #[arg(
        long,
        default_value_t = 6,
        help = "Log size of final polynomial after FRI folding (FRI only)"
    )]
    pub log_final_poly_len: usize,

    #[arg(
        long,
        default_value_t = 0,
        help = "PoW grinding bits during FRI commit phase (FRI only)"
    )]
    pub commit_pow_bits: usize,

    #[arg(
        long,
        help = "FRI query PoW bits / WHIR maximum PoW bits [default: 15 for FRI, 18 for WHIR]"
    )]
    pub query_pow_bits: Option<usize>,

    #[arg(
        long,
        default_value_t = 1,
        help = "Number of public lanes for the table packing in recursive layers"
    )]
    pub public_lanes: usize,

    #[arg(
        long,
        default_value_t = 3,
        help = "Number of ALU lanes for the table packing in recursive layers"
    )]
    pub alu_lanes: usize,

    /// Horner steps per ALU row (1 disables packing) [default: 4 for FRI, 1 for WHIR].
    #[arg(long)]
    pub horner_packed_steps: Option<usize>,

    #[arg(
        long,
        default_value_t = 1,
        help = "Number of recompose lanes for the table packing in recursive layers"
    )]
    pub recompose_lanes: usize,

    // TODO: Update once https://github.com/Plonky3/Plonky3/pull/1329 lands
    #[arg(
        long,
        help = "Targeted security level (conjectured) [default: 124 for FRI, 66 for WHIR]"
    )]
    pub security_level: Option<usize>,

    #[arg(long, default_value_t = false, help = "Enable ZK mode (HidingFriPcs)")]
    pub zk: bool,

    #[arg(
        long,
        default_value_t = false,
        help = "Disable recompose NPO (FRI only; use only Poseidon2 perm)"
    )]
    pub disable_recompose_npo: bool,

    /// Use the mixed-config arity-4 (4-to-1) native MMCS for recursive layers (level >= 1).
    ///
    /// Base proofs (level 0) always commit with arity-2; the flag only changes how aggregation
    /// layers commit and verify. The Fiat-Shamir challenger stays on the W16 Poseidon2 table while
    /// the leaf hash and 4-to-1 compression run on a W32 table. Only supported for non-ZK KoalaBear
    /// with `--hash poseidon2` (binomial `D=4` or `--quintic` `D=5`).
    #[arg(long, default_value_t = false)]
    pub arity4: bool,

    #[arg(
        long,
        default_value_t = false,
        help = "Build/prove aggregation levels >= 2 via a fixed RecursionLayerProfile instead of deriving shape from the previous proof"
    )]
    pub profile: bool,

    /// Prove the groups of each aggregation level concurrently against one shared preparation.
    ///
    /// This raises throughput for the whole tree; each individual proof then shares the cores,
    /// so its own reported proving time grows.
    #[arg(long, default_value_t = false)]
    pub concurrent_pairs: bool,
}

fn parse_aggregation_arity(value: &str) -> Result<usize, String> {
    let arity = value.parse::<usize>().map_err(|e| e.to_string())?;
    if arity < 2 {
        return Err("aggregation arity must be at least 2".into());
    }
    Ok(arity)
}

fn checked_num_leaves(arity: usize, depth: usize) -> Result<usize, &'static str> {
    if depth == 0 {
        return Err("--num-recursive-layers must be at least 1");
    }
    let depth = u32::try_from(depth).map_err(|_| "aggregation tree is too large")?;
    arity
        .checked_pow(depth)
        .ok_or("aggregation tree is too large")
}

/// Proves the dummy leaf circuit once and places that proof at every leaf position.
#[allow(dead_code)]
fn shared_leaf_proofs<SC: StarkGenericConfig>(
    num_leaves: usize,
    prove_leaf: impl FnOnce(u32) -> RecursionOutput<SC>,
) -> Vec<RecursionOutput<SC>> {
    info!("Base proof (const = 1), shared by all {num_leaves} leaves");
    let RecursionOutput(proof, data) = prove_leaf(1);
    // `BatchStarkProof` is not `Clone`, so each leaf decodes its own copy from the wire
    // encoding. That encoding omits `stark_common.lookups`, which are copied over directly.
    let bytes = postcard::to_allocvec(&proof).expect("Failed to serialize base proof");
    (0..num_leaves)
        .map(|_| {
            let mut copy: BatchStarkProof<SC> =
                postcard::from_bytes(&bytes).expect("Failed to deserialize base proof");
            copy.stark_common.lookups = proof.stark_common.lookups.clone();
            RecursionOutput(copy, Arc::clone(&data))
        })
        .collect()
}

impl Args {
    pub fn to_fri_params(&self) -> FriParams {
        FriParams {
            log_blowup: self.log_blowup,
            max_log_arity: self
                .max_log_arity
                .unwrap_or_else(|| self.default_max_log_arity()),
            cap_height: self.cap_height,
            log_final_poly_len: self.log_final_poly_len,
            commit_pow_bits: self.commit_pow_bits,
            query_pow_bits: self.pcs_options.query_pow_bits(self.query_pow_bits),
        }
    }

    /// Arity 3 folds the aggregation layers into shorter FRI chains; the hiding and Poseidon1
    /// verifier circuits instead grow past a table-height boundary with it, so they keep 2.
    fn default_max_log_arity(&self) -> usize {
        if self.zk || self.hash == HashOption::Poseidon1 {
            2
        } else {
            3
        }
    }

    pub fn table_packing(&self) -> TablePacking {
        TablePacking::new(self.public_lanes, self.alu_lanes)
            .with_horner_pack_k(
                self.pcs_options
                    .horner_packed_steps(self.horner_packed_steps),
            )
            .with_npo_lanes(NpoTypeId::recompose(), self.recompose_lanes)
    }
}

fn main() {
    keep_freed_memory_mapped();
    init_logger();

    let args = Args::parse();
    let security_level = args.pcs_options.security_level(args.security_level);
    args.pcs_options
        .assert_supported(args.zk, args.arity4, args.disable_recompose_npo);
    let fri_params = args.to_fri_params();
    let table_packing = args.table_packing();

    if let Err(message) = checked_num_leaves(args.aggregation_arity, args.num_recursive_layers) {
        clap::Error::raw(clap::error::ErrorKind::ValueValidation, message).exit();
    }

    assert_quintic_field(args.field, args.quintic);
    assert_arity4_supported(args.arity4, args.field, args.hash);

    info!(
        "{}-to-1 aggregation with field {:?}, quintic {}, hash {:?}, pcs {:?}, arity4 {}, {} aggregation recursive layers",
        args.aggregation_arity,
        args.field,
        args.quintic,
        args.hash,
        args.pcs_options.pcs,
        args.arity4,
        args.num_recursive_layers
    );

    assert!(
        !args.arity4
            && matches!((args.hash, args.field, args.quintic), (HashOption::Poseidon2, FieldOption::KoalaBear, false)),
        "this example is written for KoalaBear with Poseidon2 and the degree-4 challenge field"
    );
    koala_bear::run(
        args.num_recursive_layers,
        args.aggregation_arity,
        &fri_params,
        &table_packing,
        security_level,
        args.zk,
        args.disable_recompose_npo,
        args.profile,
        args.concurrent_pairs,
        &args.pcs_options,
    );
}

macro_rules! define_field_module {
    (
        $mod_name:ident,
        $field:ty,
        $perm:ty,
        $default_perm:path,
        $poseidon2_config:expr,
        $poseidon2_circuit_config:ty,
        $d:expr,
        $width:expr,
        $rate:expr,
        $digest_elems:expr,
        $enable_poseidon2_fn:ident,
        $default_perm_circuit:path,
        $backend_width:expr,
        $backend_rate:expr,
        $register_fn:ident,
        $gen_trace:ident,
        $params_trait:path
    ) => {
        mod $mod_name {
            use super::*;

            define_field_module_types!(
                $field,
                $perm,
                $default_perm,
                $poseidon2_config,
                $poseidon2_circuit_config,
                $d,
                $width,
                $rate,
                $digest_elems,
                $enable_poseidon2_fn,
                $default_perm_circuit,
                $backend_width,
                $backend_rate,
                enable_recompose,
                $gen_trace,
                $params_trait
            );

            define_whir_module_types!(
                $default_perm,
                $poseidon2_config,
                $poseidon2_circuit_config,
                $enable_poseidon2_fn,
                $default_perm_circuit,
                $gen_trace
            );

            // All PCS variants prove the same constant circuit at the leaves.
            macro_rules! define_base_prover {
                ($name:ident, $config_ty:ident, $base_field:ty, $base_d:expr) => {
                    fn $name(
                        constant_value: u32,
                        config: &$config_ty,
                        table_packing: &TablePacking,
                    ) -> RecursionOutput<$config_ty> {
                        let backend = FriRecursionBackend::<$backend_width, $backend_rate, _>::new(
                            $poseidon2_config,
                        )
                        .for_extension_degree::<$d>();
                        let perm = $default_perm();
                        let mut builder = CircuitBuilder::<$base_field>::new();
                        // The leaf gets the tables of a recursive layer.
                        config.prepare_circuit_for_verification(&mut builder).unwrap();
                        let relation = sb::relation(&mut builder).unwrap();
                        let circuit = builder.build().unwrap();
                        let npo_prep = <_ as PcsRecursionBackend<$config_ty, BatchOnly, D>>::non_primitive_preprocessors(&backend);
                        let air_builders = <_ as PcsRecursionBackend<$config_ty, BatchOnly, D>>::non_primitive_air_builders(&backend);
                        let (airs_degrees, primitive_columns, non_primitive_columns) =
                            get_airs_and_degrees_with_prep::<$config_ty, $base_field, $base_d>(
                                &circuit,
                                &table_packing,
                                &npo_prep,
                                &air_builders,
                                ConstraintProfile::Standard,
                            )
                            .unwrap();
                        let (airs, degrees): (Vec<_>, Vec<_>) = airs_degrees.into_iter().unzip();
                        let w = sb::witness(&perm, constant_value as u64, false);
                        let mut runner = circuit.runner();
                        sb::assign(&mut runner, &relation, &w);
                        let traces = runner.run().unwrap();
                        let ext_degrees: Vec<usize> =
                            degrees.iter().map(|&d| d + config.is_zk()).collect();
                        let prover_data =
                            ProverData::from_airs_and_degrees(config, &airs, &ext_degrees).unwrap();
                        let circuit_prover_data = CircuitProverData::new(prover_data, primitive_columns, non_primitive_columns);
                        let mut prover =
                            BatchStarkProver::new(config.clone()).with_table_packing(table_packing.clone());
                        for table_config in $poseidon2_config.output_table_configs() {
                            prover.$register_fn::<$d>(table_config);
                        }
                        if !config.disable_recompose_npo {
                            prover.register_recompose_table::<$d>(true);
                        }
                        let t_leaf = std::time::Instant::now();
                        let proof = prover
                            .prove_all_tables(&traces, &circuit_prover_data)
                            .expect("Failed to prove a transfer");
                        println!("Transfer {constant_value} proved in {:.2} s", t_leaf.elapsed().as_secs_f64());
                        report_proof_size(&proof);
                        prover
                            .verify_all_tables::<$base_field>(&proof)
                            .expect("Failed to verify a transfer proof");
                        RecursionOutput(proof, Arc::new(circuit_prover_data))
                    }

                };
            }

            define_base_prover!(prove_dummy_circuit, ConfigWithFriParams, Challenge, D);
            define_base_prover!(prove_dummy_circuit_zk, ConfigWithFriParamsZk, Challenge, D);
            // WHIR's batch verifier expects extension-field traces, including at the leaves.

            #[allow(clippy::too_many_arguments)]
            pub fn run(
                num_recursive_layers: usize,
                aggregation_arity: usize,
                fri_params: &FriParams,
                table_packing: &TablePacking,
                security_level: usize,
                zk: bool,
                disable_recompose_npo: bool,
                profile: bool,
                concurrent_pairs: bool,
                pcs_options: &PcsOptions,
            ) {
                let base_table_packing = TablePacking::new(1, 1).with_whir_horner_packing(pcs_options, table_packing)
                    .with_pcs_params(pcs_options, fri_params, security_level);
                let backend = FriRecursionBackend::<$backend_width, $backend_rate, _>::new(
                    $poseidon2_config,
                )
                .for_extension_degree::<$d>();

                let tree_depth = num_recursive_layers;
                let num_leaves = checked_num_leaves(aggregation_arity, tree_depth).unwrap();
                info!("{aggregation_arity}-ary aggregation tree: {num_leaves} base proofs, {tree_depth} levels");

                macro_rules! run_aggregation {
                    ($cfg_type:ident, $config_base:expr, $config_agg:expr, $prove_base_fn:ident, $backend:expr) => {{
                        let run = || {
                        let backend = $backend;
                        let config_base: $cfg_type = $config_base;
                        let mut proofs: Vec<RecursionOutput<$cfg_type>> = (0..num_leaves)
                            .map(|i| $prove_base_fn(i as u32 + 1, &config_base, &base_table_packing))
                            .collect();
                        let mut t_level = std::time::Instant::now();

                        // `--profile` path: a `RecursionLayerProfile` fixed point is searched for
                        // starting from level 1's proofs, re-solving (from the first pair) against
                        // each new level's own output until the profile stops changing (mirroring
                        // `solve_fixed_point`'s own documented cross-layer contract, applied at
                        // level granularity since every pair within a level shares the same
                        // circuit shape). Every level builds its own owner from the first pair and
                        // reuses it for compatible remaining pairs after checking both inputs.
                        // The profile is solved again from the first pair at each level because
                        // the output shape may legitimately evolve between levels.
                        let mut agg_profile_config: Option<$cfg_type> = None;
                        let mut agg_current_profile: Option<RecursionLayerProfile> = None;
                        let mut level = 0u32;
                        while proofs.len() > 1 {
                            if level > 0 {
                                println!("Level {level} done in {:.2} s", t_level.elapsed().as_secs_f64());
                                report_proof_size(&proofs[0].0);
                                t_level = std::time::Instant::now();
                            }
                            level += 1;
                            let pairs = proofs.len() / aggregation_arity;
                            info!(
                                "Aggregation level {level}: {} proofs -> {pairs}",
                                proofs.len()
                            );

                            if aggregation_arity != 2 {
                                let config = if profile && level >= 2 {
                                    agg_profile_config.get_or_insert_with(|| $config_agg(0)).clone()
                                } else {
                                    $config_agg(level as u64)
                                };
                                let params = ProveNextLayerParams {
                                    table_packing: if level == 1 {
                                        TablePacking::new(2, 3).with_whir_horner_packing(pcs_options, table_packing)
                                    } else {
                                        table_packing.clone()
                                    }.with_pcs_params(pcs_options, fri_params, security_level),
                                    constraint_profile: ConstraintProfile::Standard,
                                };
                                let seed = (profile && level >= 2).then(|| {
                                    agg_current_profile.clone().unwrap_or_else(|| RecursionLayerProfile {
                                        table_packing: table_packing.clone().with_pcs_params(pcs_options, fri_params, security_level),
                                        hash: HashProfile::default(),
                                        transcript: TranscriptKind::BaseDuplex,
                                        constraint_profile: ConstraintProfile::Standard,
                                    })
                                });
                                let (next, resolved) = n_to_one::aggregate_level::<$cfg_type, $cfg_type, _, D>(
                                    &proofs, aggregation_arity, &config, &config, &backend,
                                    &params, concurrent_pairs, seed.as_ref(),
                                ).unwrap_or_else(|e| panic!("Failed at level {level}: {e:?}"));
                                if let Some(resolved) = resolved {
                                    agg_current_profile = Some(resolved);
                                }
                                proofs = next;
                                continue;
                            }

                            if profile && level >= 2 {
                                let config = agg_profile_config.get_or_insert_with(|| $config_agg(0));

                                let mut next_level = Vec::with_capacity(pairs);
                                let mut level_prof: Option<RecursionLayerProfile> = None;
                                let mut level_owner: Option<PreparedAggregation<'static, 'static, $cfg_type, BatchOnly, BatchOnly, _, D>> = None;
                                for pair_idx in 0..pairs {
                                    let li = pair_idx * 2;
                                    let left_output = &proofs[li];
                                    let right_output = &proofs[li + 1];
                                    let left_table = batch_table_public_inputs(left_output);
                                    let right_table = batch_table_public_inputs(right_output);
                                    let left_input = batch_prepared_input(left_output, &left_table);
                                    let right_input = batch_prepared_input(right_output, &right_table);
                                    if level_prof.is_none() {
                                        let left = left_output.into_recursion_input::<BatchOnly>();
                                        let right = right_output.into_recursion_input::<BatchOnly>();
                                        let (circuit, _) = build_aggregation_layer_circuit::<$cfg_type, _, _, _, D>(
                                            &left, &right, config, &backend,
                                        )
                                        .unwrap_or_else(|e| panic!("Failed to build circuit at level {level}: {e:?}"));
                                        let seed = agg_current_profile.clone().unwrap_or_else(|| RecursionLayerProfile {
                                            table_packing: table_packing.clone().with_pcs_params(pcs_options, fri_params, security_level),
                                            hash: HashProfile::default(),
                                            transcript: TranscriptKind::BaseDuplex,
                                            constraint_profile: ConstraintProfile::Standard,
                                        });
                                        let resolved = solve_fixed_point_for_circuit::<$cfg_type, BatchOnly, _, D>(
                                            seed, &circuit, &backend, 8,
                                        );
                                        agg_current_profile = Some(resolved.clone());
                                        level_prof = Some(resolved);
                                    }
                                    let prof = level_prof.as_ref().unwrap();
                                    let out = if let Some(owner) = level_owner.as_ref() {
                                        match owner.check_inputs(&left_input, &right_input) {
                                            Ok(()) => owner.prove(left_input, right_input),
                                            Err(error) if is_prepared_input_mismatch(&error) => {
                                                let owner = PreparedAggregation::new_with_profile(
                                                    PreparedSource::batch(&left_output.0, &left_output.0.stark_common, &left_table),
                                                    PreparedSource::batch(&right_output.0, &right_output.0.stark_common, &right_table),
                                                    config.clone(), backend.clone(), prof.clone(),
                                                )
                                                .unwrap_or_else(|e| panic!("Failed to reprepare level {level}, pair {pair_idx}: {e:?}"));
                                                let out = owner.prove(left_input, right_input);
                                                level_owner = Some(owner);
                                                out
                                            }
                                            Err(e) => panic!("Failed to validate level {level}, pair {pair_idx}: {e:?}"),
                                        }
                                    } else {
                                        let owner = PreparedAggregation::new_with_profile(
                                            PreparedSource::batch(&left_output.0, &left_output.0.stark_common, &left_table),
                                            PreparedSource::batch(&right_output.0, &right_output.0.stark_common, &right_table),
                                            config.clone(), backend.clone(), prof.clone(),
                                        )
                                        .unwrap_or_else(|e| panic!("Failed to prepare level {level}, pair {pair_idx}: {e:?}"));
                                        let out = owner.prove(left_input, right_input);
                                        level_owner = Some(owner);
                                        out
                                    }
                                    .unwrap_or_else(|e| panic!("Failed at level {level}, pair {pair_idx}: {e:?}"));

                                    report_proof_size(&out.0);
                                    let mut verifier = BatchStarkProver::new(config.clone())
                                        .with_table_packing(prof.table_packing.clone());
                                    for table_config in $poseidon2_config.output_table_configs() {
                                        verifier.$register_fn::<$d>(table_config);
                                    }
                                    if !disable_recompose_npo {
                                        verifier.register_recompose_table::<$d>(true);
                                    }
                                    verifier
                                        .verify_all_tables::<Challenge>(&out.0)
                                        .unwrap_or_else(|e| {
                                            panic!("Verification failed at level {level}, pair {pair_idx}: {e:?}")
                                        });
                                    next_level.push(out);
                                }
                                proofs = next_level;
                                continue;
                            }

                            let agg_params = ProveNextLayerParams {
                                table_packing: if level == 1 {
                                    TablePacking::new(2, 2).with_whir_horner_packing(pcs_options, table_packing)
                                } else {
                                    table_packing.clone()
                                }
                                .with_pcs_params(pcs_options, fri_params, security_level),
                                constraint_profile: ConstraintProfile::Standard,
                            };
                            let agg_config: $cfg_type = $config_agg(level as u64);

                            let verify_output = |pair_idx: usize, out: &RecursionOutput<$cfg_type>| {
                                report_proof_size(&out.0);
                                let mut verifier = BatchStarkProver::new(agg_config.clone())
                                    .with_table_packing(agg_params.table_packing.clone());
                                for table_config in $poseidon2_config.output_table_configs() {
                                    verifier.$register_fn::<$d>(table_config);
                                }
                                if !disable_recompose_npo {
                                    verifier.register_recompose_table::<$d>(true);
                                }
                                verifier
                                    .verify_all_tables::<Challenge>(&out.0)
                                    .unwrap_or_else(|e| {
                                        panic!("Verification failed at level {level}, pair {pair_idx}: {e:?}")
                                    });
                            };

                            if concurrent_pairs && pairs > 1 {
                                let prepare_pair = |pair_idx: usize| {
                                    let left_output = &proofs[pair_idx * 2];
                                    let right_output = &proofs[pair_idx * 2 + 1];
                                    let left_table = batch_table_public_inputs(left_output);
                                    let right_table = batch_table_public_inputs(right_output);
                                    PreparedAggregation::new(
                                        PreparedSource::batch(&left_output.0, &left_output.0.stark_common, &left_table),
                                        PreparedSource::batch(&right_output.0, &right_output.0.stark_common, &right_table),
                                        agg_config.clone(), backend.clone(), agg_params.clone(),
                                    )
                                    .unwrap_or_else(|e| panic!("Failed to prepare level {level}, pair {pair_idx}: {e:?}"))
                                };
                                let prove_pair = |pair_idx: usize, owner: &PreparedAggregation<'static, 'static, $cfg_type, BatchOnly, BatchOnly, _, D>| {
                                    let left_output = &proofs[pair_idx * 2];
                                    let right_output = &proofs[pair_idx * 2 + 1];
                                    let left_table = batch_table_public_inputs(left_output);
                                    let right_table = batch_table_public_inputs(right_output);
                                    let left_input = batch_prepared_input(left_output, &left_table);
                                    let right_input = batch_prepared_input(right_output, &right_table);
                                    match owner.check_inputs(&left_input, &right_input) {
                                        Ok(()) => owner.prove(left_input, right_input),
                                        Err(error) if is_prepared_input_mismatch(&error) => {
                                            prepare_pair(pair_idx).prove(left_input, right_input)
                                        }
                                        Err(e) => panic!("Failed to validate level {level}, pair {pair_idx}: {e:?}"),
                                    }
                                    .unwrap_or_else(|e| panic!("Failed at level {level}, pair {pair_idx}: {e:?}"))
                                };
                                // Every pair of a level shares one prepared circuit. The first pair
                                // prepares it and proves alone, which also fills the shared DFT
                                // twiddle caches: `Radix2DitParallel` computes a missing entry under a
                                // spin lock while running parallel work, and a concurrent proof stealing
                                // that work would spin on the same lock forever.
                                let level_owner = prepare_pair(0);
                                let mut next_level = vec![prove_pair(0, &level_owner)];
                                let rest: Vec<_> = (1..pairs)
                                    .into_par_iter()
                                    .map(|pair_idx| prove_pair(pair_idx, &level_owner))
                                    .collect();
                                next_level.extend(rest);
                                for (pair_idx, out) in next_level.iter().enumerate() {
                                    verify_output(pair_idx, out);
                                }
                                proofs = next_level;
                                continue;
                            }

                            let mut next_level = Vec::with_capacity(pairs);
                            let mut level_owner: Option<PreparedAggregation<'static, 'static, $cfg_type, BatchOnly, BatchOnly, _, D>> = None;
                            for pair_idx in 0..pairs {
                                let li = pair_idx * 2;
                                let left_output = &proofs[li];
                                let right_output = &proofs[li + 1];
                                let left_table = batch_table_public_inputs(left_output);
                                let right_table = batch_table_public_inputs(right_output);
                                let left_input = batch_prepared_input(left_output, &left_table);
                                let right_input = batch_prepared_input(right_output, &right_table);
                                let out = if let Some(owner) = level_owner.as_ref() {
                                    match owner.check_inputs(&left_input, &right_input) {
                                        Ok(()) => owner.prove(left_input, right_input),
                                        Err(error) if is_prepared_input_mismatch(&error) => {
                                            let owner = PreparedAggregation::new(
                                                PreparedSource::batch(&left_output.0, &left_output.0.stark_common, &left_table),
                                                PreparedSource::batch(&right_output.0, &right_output.0.stark_common, &right_table),
                                                agg_config.clone(), backend.clone(), agg_params.clone(),
                                            )
                                            .unwrap_or_else(|e| panic!("Failed to reprepare level {level}, pair {pair_idx}: {e:?}"));
                                            let out = owner.prove(left_input, right_input);
                                            level_owner = Some(owner);
                                            out
                                        }
                                        Err(e) => panic!("Failed to validate level {level}, pair {pair_idx}: {e:?}"),
                                    }
                                } else {
                                    let owner = PreparedAggregation::new(
                                        PreparedSource::batch(&left_output.0, &left_output.0.stark_common, &left_table),
                                        PreparedSource::batch(&right_output.0, &right_output.0.stark_common, &right_table),
                                        agg_config.clone(), backend.clone(), agg_params.clone(),
                                    )
                                    .unwrap_or_else(|e| panic!("Failed to prepare level {level}, pair {pair_idx}: {e:?}"));
                                    let out = owner.prove(left_input, right_input);
                                    level_owner = Some(owner);
                                    out
                                }
                                .unwrap_or_else(|e| panic!("Failed at level {level}, pair {pair_idx}: {e:?}"));

                                verify_output(pair_idx, &out);
                                next_level.push(out);
                            }
                            proofs = next_level;
                        }
                        println!("Level {level} done in {:.2} s", t_level.elapsed().as_secs_f64());
                        println!("Root:");
                        report_proof_size(&proofs[0].0);
                        };
                        run();
                    }};
                }

                assert!(pcs_options.pcs != PcsOption::Whir, "this example is written for the FRI backend");
                if zk {
                    run_aggregation!(
                        ConfigWithFriParamsZk,
                        config_with_fri_params_zk(fri_params, security_level, disable_recompose_npo, 0),
                        |lvl| config_with_fri_params_zk(
                            fri_params,
                            security_level,
                            disable_recompose_npo,
                            lvl,
                        ),
                        prove_dummy_circuit_zk,
                        backend.clone()
                    );
                } else {
                    run_aggregation!(
                        ConfigWithFriParams,
                        config_with_fri_params(fri_params, security_level, disable_recompose_npo),
                        |_lvl| config_with_fri_params(
                            fri_params,
                            security_level,
                            disable_recompose_npo,
                        ),
                        prove_dummy_circuit,
                        backend.clone()
                    );
                }

                info!("All levels verified successfully");
            }
        }
    };
}

define_field_module!(
    koala_bear,
    p3_koala_bear::KoalaBear,
    p3_koala_bear::Poseidon2KoalaBear<16>,
    p3_koala_bear::default_koalabear_poseidon2_16,
    Poseidon2Config::KOALA_BEAR_D4_W16,
    p3_poseidon2_circuit_air::KoalaBearD4Width16,
    4,
    16,
    8,
    8,
    enable_poseidon2_perm,
    p3_koala_bear::default_koalabear_poseidon2_16,
    16,
    8,
    register_poseidon2_table,
    generate_poseidon2_trace,
    p3_circuit::ops::Poseidon2Params
);

/// The transfer relation and a witness for it: the same text as
/// circuit-prover/examples/sb_transfer.rs.
mod sb {
    use std::error::Error;

    use p3_circuit::ops::{NpoPrivateData, Poseidon2Config, Poseidon2PermPrivateData};
    use p3_circuit::{CircuitBuilder, CircuitRunner, ExprId, NonPrimitiveOpId};
    use p3_field::extension::BinomialExtensionField;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
    use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear};
    use p3_symmetric::Permutation;

    type Base = KoalaBear;
    type E = BinomialExtensionField<Base, 4>;
    type Perm = Poseidon2KoalaBear<16>;
    type Digest = [E; 2];
    const CFG: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D4_W16;
    const DEPTH: usize = 32;
    const LIMB_BITS: usize = 28;

    fn e(x: u64) -> E {
        E::from_prime_subfield(Base::from_u64(x))
    }

    // ---- the same functions outside the circuit ----

    fn flat(limbs: &[E]) -> Vec<Base> {
        limbs.iter().flat_map(|l| l.as_basis_coefficients_slice().to_vec()).collect()
    }
    fn digest_of(state: &[Base; 16]) -> Digest {
        [
            E::from_basis_coefficients_slice(&state[0..4]).unwrap(),
            E::from_basis_coefficients_slice(&state[4..8]).unwrap(),
        ]
    }
    /// The builder's `add_hash_slice`: two limbs a permutation, written over the state.
    fn h(perm: &Perm, limbs: &[E]) -> Digest {
        let mut state = [Base::ZERO; 16];
        for chunk in limbs.chunks(2) {
            let b = flat(chunk);
            state[..b.len()].copy_from_slice(&b);
            state = perm.permute(state);
        }
        digest_of(&state)
    }
    /// One level of the tree: the permutation of left ‖ right, first two limbs.
    fn two(perm: &Perm, l: &Digest, r: &Digest) -> Digest {
        let mut state = [Base::ZERO; 16];
        state[0..8].copy_from_slice(&flat(l));
        state[8..16].copy_from_slice(&flat(r));
        digest_of(&perm.permute(state))
    }
    fn tagged(tag: u64, parts: &[&[E]]) -> Vec<E> {
        let mut v = vec![e(tag)];
        for p in parts {
            v.extend_from_slice(p);
        }
        v
    }
    fn split(value: u64) -> [E; 2] {
        assert!(value < 1 << (2 * LIMB_BITS));
        [e(value & ((1 << LIMB_BITS) - 1)), e(value >> LIMB_BITS)]
    }

    // ---- the relation ----

    pub struct In {
        sk: [ExprId; 2],
        value: [ExprId; 2],
        rho: [ExprId; 2],
        dirs: Vec<ExprId>,
        path_ops: Vec<NonPrimitiveOpId>,
    }
    pub struct Out {
        value: [ExprId; 2],
        pk: [ExprId; 2],
    }
    pub struct Relation {
        ins: Vec<In>,
        outs: Vec<Out>,
        carry: [ExprId; 2],
    }

    fn hash_t(b: &mut CircuitBuilder<E>, tag: u64, parts: &[&[ExprId]]) -> Result<[ExprId; 2], Box<dyn Error>> {
        let mut v = vec![b.alloc_const(e(tag), "tag")];
        for p in parts {
            v.extend_from_slice(p);
        }
        let o = b.add_hash_slice(&CFG, &v, true)?;
        Ok([o[0], o[1]])
    }
    /// A private digest. The builder wants every private input to enter an arithmetic
    /// row before a hash reads it, so each limb is added to a constant once; the sum is unused. (Squaring it would
    /// name the limb twice in one row and unbalance the witness bus.)
    fn secret(b: &mut CircuitBuilder<E>, label: &'static str) -> [ExprId; 2] {
        let x = [b.alloc_private_input(label), b.alloc_private_input(label)];
        let one = b.alloc_const(E::ONE, "1");
        for l in x {
            let _ = b.add(l, one);
        }
        x
    }
    /// cm: the tag and the two value limbs are base-field elements, so they travel as the
    /// coefficients of one limb (the recompose table checks the packing).
    fn commit(
        b: &mut CircuitBuilder<E>,
        value: &[ExprId; 2],
        pk: &[ExprId; 2],
        rho: &[ExprId; 2],
    ) -> Result<[ExprId; 2], Box<dyn Error>> {
        let tag = b.alloc_const(e(2), "tag");
        let zero = b.alloc_const(E::ZERO, "0");
        let head = b.recompose_base_coeffs_to_ext_with_coeff_lookups::<Base>(&[tag, value[0], value[1], zero])?;
        let o = b.add_hash_slice(&CFG, &[head, pk[0], pk[1], rho[0], rho[1]], true)?;
        Ok([o[0], o[1]])
    }
    fn cm_of(perm: &Perm, value: u64, pk: &Digest, rho: &Digest) -> Digest {
        let mask = (1u64 << LIMB_BITS) - 1;
        let head = E::from_basis_coefficients_slice(&[
            Base::from_u64(2),
            Base::from_u64(value & mask),
            Base::from_u64(value >> LIMB_BITS),
            Base::ZERO,
        ])
        .unwrap();
        h(perm, &[head, pk[0], pk[1], rho[0], rho[1]])
    }
    fn limb(b: &mut CircuitBuilder<E>) -> Result<ExprId, Box<dyn Error>> {
        let x = b.alloc_private_input("value limb");
        b.decompose_to_bits::<Base>(x, LIMB_BITS)?;
        Ok(x)
    }

    /// Public inputs, in order: anchor (2), nf_1 (2), nf_2 (2), cm_1 (2), cm_2 (2),
    /// fee (2 limbs), body (2). Private inputs are allocated in the order `witness` gives them.
    pub fn relation(b: &mut CircuitBuilder<E>) -> Result<Relation, Box<dyn Error>> {
        let anchor = [b.public_input(), b.public_input()];
        let nf_pub: Vec<[ExprId; 2]> = (0..2).map(|_| [b.public_input(), b.public_input()]).collect();
        let cm_pub: Vec<[ExprId; 2]> = (0..2).map(|_| [b.public_input(), b.public_input()]).collect();
        let fee = [b.public_input(), b.public_input()];
        for f in fee {
            b.decompose_to_bits::<Base>(f, LIMB_BITS)?;
        }
        let _body = [b.public_input(), b.public_input()];

        let mut ins = Vec::new();
        let mut nfs = Vec::new();
        for i in 0..2 {
            let sk = secret(b, "sk");
            let value = [limb(b)?, limb(b)?];
            let rho = secret(b, "rho");
            let pk = hash_t(b, 1, &[&sk])?;
            let cm = commit(b, &value, &pk, &rho)?;
            let nf = hash_t(b, 3, &[&sk, &rho])?;
            b.connect(nf[0], nf_pub[i][0]);
            b.connect(nf[1], nf_pub[i][1]);
            let dirs: Vec<ExprId> = (0..DEPTH)
                .map(|_| {
                    let d = b.alloc_private_input("direction");
                    b.assert_bool(d);
                    d
                })
                .collect();
            let mut openings = vec![Vec::new(); DEPTH];
            openings[0] = cm.to_vec();
            let path_ops = b.add_mmcs_verify(CFG, &openings, &dirs, &anchor)?;
            nfs.push(nf);
            ins.push(In { sk, value, rho, dirs, path_ops });
        }
        let mut outs = Vec::new();
        for j in 0..2 {
            let value = [limb(b)?, limb(b)?];
            let pk = secret(b, "pk");
            let jc = b.alloc_const(e(j as u64), "j");
            let rho = hash_t(b, 4, &[&nfs[0], &nfs[1], &[jc]])?;
            let cm = commit(b, &value, &pk, &rho)?;
            b.connect(cm[0], cm_pub[j][0]);
            b.connect(cm[1], cm_pub[j][1]);
            outs.push(Out { value, pk });
        }
        // in_1 + in_2 = out_1 + out_2 + fee over the integers, limb by limb with one
        // carry k in {-2, …, 1}: every limb is below 2^28, so both sides of each
        // equation stay far below the modulus.
        let c0 = b.alloc_private_input("carry bit");
        let c1 = b.alloc_private_input("carry bit");
        b.assert_bool(c0);
        b.assert_bool(c1);
        let two_c = b.alloc_const(e(2), "2");
        let k = {
            let t = b.mul(two_c, c1);
            let t = b.add(t, c0);
            b.sub(t, two_c)
        };
        let shift = b.alloc_const(e(1 << LIMB_BITS), "2^28");
        let mut diff = Vec::new();
        for l in 0..2 {
            let a = b.add(ins[0].value[l], ins[1].value[l]);
            let o = b.add(outs[0].value[l], outs[1].value[l]);
            let o = b.add(o, fee[l]);
            diff.push(b.sub(a, o));
        }
        let ks = b.mul(k, shift);
        b.connect(diff[0], ks);
        let z = b.add(diff[1], k);
        b.assert_zero(z);
        Ok(Relation { ins, outs, carry: [c0, c1] })
    }

    // ---- a witness: two notes in a tree that holds only them, two outputs, a fee ----

    pub struct Witness {
        public: Vec<E>,
        private: Vec<E>,
        siblings: Vec<Vec<Digest>>,
    }

    pub fn witness(perm: &Perm, seed: u64, tamper: bool) -> Witness {
        let d = |a: u64, c: u64| -> Digest { h(perm, &[e(seed), e(a), e(c)]) };
        let sks = [d(10, 0), d(10, 1)];
        let rhos = [d(11, 0), d(11, 1)];
        let values = [700_000_000_000u64 + seed, 41_000_000_123];
        let fee = 1_000u64;
        let out_values = [values[0] + values[1] - fee - 5_000_000_000, 5_000_000_000 + tamper as u64];
        let pks: Vec<Digest> = sks.iter().map(|sk| h(perm, &tagged(1, &[sk]))).collect();
        let cms: Vec<Digest> =
            (0..2).map(|i| cm_of(perm, values[i], &pks[i], &rhos[i])).collect();
        let nfs: Vec<Digest> = (0..2).map(|i| h(perm, &tagged(3, &[&sks[i], &rhos[i]]))).collect();
        // The tree: leaves 0 and 1 are the two notes, every other leaf is zero.
        let mut empty = vec![[E::ZERO; 2]];
        for l in 0..DEPTH {
            empty.push(two(perm, &empty[l], &empty[l]));
        }
        let mut anchor = two(perm, &cms[0], &cms[1]);
        for l in 1..DEPTH {
            anchor = two(perm, &anchor, &empty[l]);
        }
        let out_pks = [d(12, 0), d(12, 1)];
        let out_cms: Vec<Digest> = (0..2)
            .map(|j| {
                let rho = h(perm, &tagged(4, &[&nfs[0], &nfs[1], &[e(j as u64)]]));
                cm_of(perm, out_values[j], &out_pks[j], &rho)
            })
            .collect();
        let body = d(13, 0);

        let mut public = anchor.to_vec();
        public.extend(nfs.iter().flatten());
        public.extend(out_cms.iter().flatten());
        public.extend(split(fee));
        public.extend(body);

        let mut private = Vec::new();
        let mut siblings = Vec::new();
        for i in 0..2 {
            private.extend(sks[i]);
            private.extend(split(values[i]));
            private.extend(rhos[i]);
            private.push(e(i as u64));
            private.extend(std::iter::repeat_n(E::ZERO, DEPTH - 1));
            let mut s = vec![cms[1 - i]];
            s.extend(empty[1..DEPTH].iter().copied());
            siblings.push(s);
        }
        for j in 0..2 {
            private.extend(split(out_values[j]));
            private.extend(out_pks[j]);
        }
        // The carry of the low limbs.
        let low = |v: u64| (v & ((1 << LIMB_BITS) - 1)) as i64;
        let k = (low(values[0]) + low(values[1]) - low(out_values[0]) - low(out_values[1]) - low(fee)) >> LIMB_BITS;
        let k2 = (k + 2) as u64;
        private.push(e(k2 & 1));
        private.push(e(k2 >> 1));
        Witness { public, private, siblings }
    }


    pub fn assign(runner: &mut CircuitRunner<'_, E>, rel: &Relation, w: &Witness) {
        runner.set_public_inputs(&w.public).unwrap();
        runner.set_private_inputs(&w.private).unwrap();
        for (i, input) in rel.ins.iter().enumerate() {
            for (op, s) in input.path_ops.iter().zip(&w.siblings[i]) {
                runner
                    .set_private_data(*op, NpoPrivateData::new(Poseidon2PermPrivateData { sibling: s.to_vec() }))
                    .unwrap();
            }
        }
        let _ = (&rel.ins[0].sk, &rel.ins[0].rho, &rel.ins[0].dirs, &rel.outs[0].pk, &rel.carry);
    }
}
