//! The hash-only transfer relation of Shielded Bitcoin's study as the base proof of
//! the library's recursive example (recursive_fibonacci.rs at 3a69ba6, adapted: the base
//! circuit, its tables, one field). Backs docs/POST-QUANTUM.md §4.0h.
//!
//! Original header: Recursive Fibonacci proof verification example.
//!
//! This example demonstrates end-to-end multi-layer recursive verification:
//! 1. **Layer 0 (Base)**: Create a Fibonacci(n) circuit and prove it with Plonky3 STARK
//! 2. **Layer 1+ (Recursive)**: Build verification circuits that check the previous layer's proof,
//!    then prove each verification circuit itself
//!
//! ## What this proves
//!
//! The final proof attests that:
//! - The original Fibonacci(n) computation was performed correctly
//! - All intermediate Plonky3 STARK verifications succeeded
//! - The recursive proof chain is valid
//!
//! ## Multi-layer recursion
//!
//! This example supports configurable recursion depth via `--num-recursive-layers`.
//! Each recursive layer verifies the previous layer's proof, creating a chain of proofs.
//!
//! ## Usage
//!
//! ```bash
//! # Basic usage with default parameters (3 recursive layers)
//! cargo run --release --example recursive_fibonacci -- --field koala-bear --n 10000
//!
//! # KoalaBear with quintic challenge extension (D = 5)
//! cargo run --release --example recursive_fibonacci -- --field koala-bear --quintic --n 10000
//!
//! # WHIR with the same base computation and configurable recursion depth
//! cargo run --release --example recursive_fibonacci -- --pcs whir --num-recursive-layers 2
//!
//! # With custom FRI parameters and recursion depth
//! cargo run --release --example recursive_fibonacci -- \
//!     --field koala-bear \
//!     --n 10000 \
//!     --num-recursive-layers 5 \
//!     --log-blowup 3 \
//!     --max-log-arity 4 \
//!     --log-final-poly-len 5 \
//!     --query-pow-bits 16
//! ```

#[macro_use]
mod common;
use common::*;
use p3_batch_stark::ProverData;

#[derive(Parser, Debug)]
#[command(version, about = "Recursive Fibonacci proof verification example")]
struct Args {
    #[command(flatten)]
    pub pcs_options: PcsOptions,

    /// The Fibonacci index to compute (F(n)).
    #[arg(short, long, default_value_t = 100)]
    n: usize,

    /// Number of recursive verification layers (1 = verify base once, 3 = base + 3 recursive layers).
    #[arg(
        long,
        default_value_t = 3,
        help = "Number of recursive verification layers"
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

    #[arg(
        long,
        default_value_t = 2,
        help = "Maximum arity allowed during FRI folding phases (FRI only)"
    )]
    pub max_log_arity: usize,

    #[arg(long, default_value_t = 0, help = "Height of the Merkle cap to open")]
    pub cap_height: usize,

    #[arg(
        long,
        default_value_t = 5,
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

    #[arg(
        long,
        default_value_t = false,
        help = "Disable recompose NPO (FRI only; use only Poseidon2 perm)"
    )]
    pub disable_recompose_npo: bool,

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
        help = "Build/prove recursion layers >= 2 via a fixed RecursionLayerProfile instead of deriving shape from the previous proof"
    )]
    pub profile: bool,
}

impl Args {
    pub const fn to_fri_params(&self) -> FriParams {
        FriParams {
            log_blowup: self.log_blowup,
            max_log_arity: self.max_log_arity,
            cap_height: self.cap_height,
            log_final_poly_len: self.log_final_poly_len,
            commit_pow_bits: self.commit_pow_bits,
            query_pow_bits: self.pcs_options.query_pow_bits(self.query_pow_bits),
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
        .assert_supported(args.zk, false, args.disable_recompose_npo);
    let fri_params = args.to_fri_params();
    let table_packing = args.table_packing();

    if args.num_recursive_layers < 1 {
        panic!("Number of recursive layers should be at least 1");
    }

    assert_quintic_field(args.field, args.quintic);

    info!(
        "Recursively proving {} Fibonacci iterations with field {:?}, quintic {}, hash {:?}, pcs {:?}",
        args.n, args.field, args.quintic, args.hash, args.pcs_options.pcs
    );

    assert!(
        matches!((args.hash, args.field, args.quintic), (HashOption::Poseidon2, FieldOption::KoalaBear, false)),
        "this example is written for KoalaBear with Poseidon2 and the degree-4 challenge field"
    );
    koala_bear::run(
        args.n,
        args.num_recursive_layers,
        &fri_params,
        &table_packing,
        security_level,
        args.zk,
        args.disable_recompose_npo,
        args.profile,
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

            #[allow(clippy::too_many_arguments)]
            pub fn run(
                n: usize,
                num_recursive_layers: usize,
                fri_params: &FriParams,
                table_packing: &TablePacking,
                security_level: usize,
                zk: bool,
                disable_recompose_npo: bool,
                profile: bool,
                pcs_options: &PcsOptions,
            ) {
                let backend =
                    FriRecursionBackend::<$backend_width, $backend_rate, _>::new($poseidon2_config)
                        .for_extension_degree::<$d>();

                macro_rules! run_layers {
                    ($cfg_type:ident, $config_0:expr, $config_recursive:expr, $backend:expr, $base_field:ty, $base_d:expr) => {{
                        let run = || {
                        let backend = $backend;
                        let perm_0 = $default_perm();
                        let mut builder = CircuitBuilder::<$base_field>::new();
                        let config_0: $cfg_type = $config_0;
                        // The base proof gets the tables of a recursive layer, so that the
                        // next layer finds the shape it expects.
                        config_0.prepare_circuit_for_verification(&mut builder).unwrap();
                        let relation = sb::relation(&mut builder).unwrap();
                        let base_circuit = builder.build().unwrap();
                        let table_packing_0 = TablePacking::new(1, 1).with_whir_horner_packing(pcs_options, table_packing).with_pcs_params(
                            pcs_options,
                            fri_params,
                            security_level,
                        );

                        let w = sb::witness(&perm_0, n as u64, false);
                        let traces_0 = {
                            let mut runner_0 = base_circuit.runner();
                            sb::assign(&mut runner_0, &relation, &w);
                            runner_0.run().unwrap()
                        };
                        let npo_prep_0 = <_ as PcsRecursionBackend<$cfg_type, BatchOnly, D>>::non_primitive_preprocessors(&backend);
                        let air_builders_0 = <_ as PcsRecursionBackend<$cfg_type, BatchOnly, D>>::non_primitive_air_builders(&backend);

                        let (airs_degrees_0, primitive_columns_0, non_primitive_columns_0) =
                            get_airs_and_degrees_with_prep::<$cfg_type, $base_field, $base_d>(
                                &base_circuit,
                                &table_packing_0,
                                &npo_prep_0,
                                &air_builders_0,
                                ConstraintProfile::Standard,
                            )
                            .unwrap();
                        let (airs_0, degrees_0): (Vec<_>, Vec<usize>) =
                            airs_degrees_0.into_iter().unzip();
                        let ext_degrees_0: Vec<usize> =
                            degrees_0.iter().map(|&d| d + config_0.is_zk()).collect();
                        let prover_data_0 =
                            ProverData::from_airs_and_degrees(&config_0, &airs_0, &ext_degrees_0)
                                .unwrap();
                        let circuit_prover_data_0 = CircuitProverData::new(
                            prover_data_0,
                            primitive_columns_0,
                            non_primitive_columns_0,
                        );
                        let mut prover_0 = BatchStarkProver::new(config_0.clone())
                            .with_table_packing(table_packing_0);
                        for table_config in $poseidon2_config.output_table_configs() {
                            prover_0.$register_fn::<$d>(table_config);
                        }
                        if !disable_recompose_npo {
                            prover_0.register_recompose_table::<$d>(true);
                        }
                        let t_0 = std::time::Instant::now();
                        let proof_0 = prover_0
                            .prove_all_tables(&traces_0, &circuit_prover_data_0)
                            .expect("Failed to prove base circuit");
                        println!("Transfer proved in {:.2} s", t_0.elapsed().as_secs_f64());
                        report_proof_size(&proof_0);
                        prover_0
                            .verify_all_tables::<$base_field>(&proof_0)
                            .expect("Failed to verify base proof");

                        if num_recursive_layers == 0 {
                            info!("Recursive proof verified successfully");
                            return;
                        }

                        let mut output = RecursionOutput(proof_0, Arc::new(circuit_prover_data_0));

                        // Keep an owner only after two consecutive native input contracts match.
                        // A witness count alone cannot authorize reusing a prepared verifier.
                        let mut pending_owner: Option<
                            PreparedLayer<'static, $cfg_type, BatchOnly, _, D>,
                        > = None;
                        let mut stable_owner: Option<
                            PreparedLayer<'static, $cfg_type, BatchOnly, _, D>,
                        > = None;
                        let mut stable_seed: Option<u64> = None;

                        // `--profile` path: a `RecursionLayerProfile` fixed point is searched for
                        // starting from layer 1's proof, re-solving against each new layer's own
                        // output until the profile stops changing (mirroring
                        // `solve_fixed_point`'s own documented cross-layer contract: one call
                        // only fits the single proof it solved against, so reaching a true fixed
                        // point requires solving again against a layer actually proved under the
                        // candidate). Once a solve leaves the profile unchanged, that layer's
                        // owner is retained and reused only after its input contract is checked.
                        let mut profile_config: Option<$cfg_type> = None;
                        let mut current_profile: Option<RecursionLayerProfile> = None;
                        let mut profile_owner: Option<
                            PreparedLayer<'static, $cfg_type, BatchOnly, _, D>,
                        > = None;

                        for layer in 1..=num_recursive_layers {
                            if profile && layer >= 2 {
                                let config =
                                    profile_config.get_or_insert_with(|| $config_recursive(0u64));
                                let table_public_inputs = batch_table_public_inputs(&output);
                                let input = batch_prepared_input(&output, &table_public_inputs);
                                let recursion_input = output.into_recursion_input::<BatchOnly>();

                                if let Some(owner) = profile_owner.as_ref() {
                                    match owner.check_input(&input) {
                                        Ok(()) => {
                                            let out = owner.prove(input).unwrap_or_else(|e| {
                                                panic!("Failed to prove layer {layer}: {e:?}")
                                            });
                                            report_proof_size(&out.0);
                                            let mut prover = BatchStarkProver::new(config.clone())
                                                .with_table_packing(
                                                    owner.params().table_packing.clone(),
                                                );
                                            for table_config in
                                                $poseidon2_config.output_table_configs()
                                            {
                                                prover.$register_fn::<$d>(table_config);
                                            }
                                            if !disable_recompose_npo {
                                                prover.register_recompose_table::<$d>(true);
                                            }
                                            prover
                                                .verify_all_tables::<Challenge>(&out.0)
                                                .unwrap_or_else(|e| {
                                                    panic!("Failed to verify layer {layer}: {e:?}")
                                                });
                                            output = out;
                                            continue;
                                        }
                                        Err(error) if is_prepared_input_mismatch(&error) => {}
                                        Err(e) => panic!("Failed to validate layer {layer}: {e:?}"),
                                    }
                                }

                                let seed = current_profile.clone().unwrap_or_else(|| {
                                    RecursionLayerProfile {
                                        table_packing: table_packing.clone().with_pcs_params(
                                            pcs_options,
                                            fri_params,
                                            security_level,
                                        ),
                                        hash: HashProfile::default(),
                                        transcript: TranscriptKind::BaseDuplex,
                                        constraint_profile: ConstraintProfile::Standard,
                                    }
                                });
                                let resolved = solve_fixed_point::<$cfg_type, BatchOnly, _, D>(
                                    seed.clone(),
                                    &recursion_input,
                                    config,
                                    &backend,
                                    8,
                                )
                                .unwrap_or_else(|e| {
                                    panic!("solve_fixed_point failed before layer {layer}: {e:?}")
                                });
                                let already_stable = current_profile.as_ref() == Some(&resolved);
                                current_profile = Some(resolved.clone());

                                let source = batch_prepared_source(&output, &table_public_inputs);
                                let owner = PreparedLayer::new_with_profile(
                                    source,
                                    config.clone(),
                                    backend.clone(),
                                    resolved.clone(),
                                )
                                .unwrap_or_else(|e| {
                                    panic!("Failed to prepare layer {layer}: {e:?}")
                                });
                                let out = owner.prove(input).unwrap_or_else(|e| {
                                    panic!("Failed to prove layer {layer}: {e:?}")
                                });

                                report_proof_size(&out.0);
                                let mut prover = BatchStarkProver::new(config.clone())
                                    .with_table_packing(resolved.table_packing.clone());
                                for table_config in $poseidon2_config.output_table_configs() {
                                    prover.$register_fn::<$d>(table_config);
                                }
                                if !disable_recompose_npo {
                                    prover.register_recompose_table::<$d>(true);
                                }
                                prover
                                    .verify_all_tables::<Challenge>(&out.0)
                                    .unwrap_or_else(|e| {
                                        panic!("Failed to verify layer {layer}: {e:?}")
                                    });

                                output = out;
                                if already_stable {
                                    profile_owner = Some(owner);
                                }
                                continue;
                            }

                            let params = ProveNextLayerParams {
                                table_packing: table_packing.clone().with_pcs_params(
                                    pcs_options,
                                    fri_params,
                                    security_level,
                                ),
                                constraint_profile: ConstraintProfile::Standard,
                            };
                            let seed = stable_seed.unwrap_or(layer as u64);
                            let config: $cfg_type = $config_recursive(seed);

                            let table_public_inputs = batch_table_public_inputs(&output);
                            let input = batch_prepared_input(&output, &table_public_inputs);
                            let use_stable = stable_owner.is_some();
                            let t_layer = std::time::Instant::now();
                            let out = if use_stable {
                                let owner = stable_owner.as_ref().unwrap();
                                match owner.check_input(&input) {
                                    Ok(()) => owner.prove(input),
                                    Err(error) if is_prepared_input_mismatch(&error) => {
                                        let source =
                                            batch_prepared_source(&output, &table_public_inputs);
                                        let owner = PreparedLayer::new(
                                            source,
                                            config.clone(),
                                            backend.clone(),
                                            params.clone(),
                                        )
                                        .unwrap_or_else(|e| {
                                            panic!("Failed to reprepare layer {layer}: {e:?}")
                                        });
                                        let out = owner.prove(input);
                                        stable_owner = Some(owner);
                                        out
                                    }
                                    Err(e) => panic!("Failed to validate layer {layer}: {e:?}"),
                                }
                            } else {
                                let source = batch_prepared_source(&output, &table_public_inputs);
                                let owner = PreparedLayer::new(
                                    source,
                                    config.clone(),
                                    backend.clone(),
                                    params.clone(),
                                )
                                .unwrap_or_else(|e| {
                                    panic!("Failed to prepare layer {layer}: {e:?}")
                                });
                                let matches_previous = match pending_owner.as_ref() {
                                    Some(previous) => match previous.check_input(&input) {
                                        Ok(()) => true,
                                        Err(error) if is_prepared_input_mismatch(&error) => false,
                                        Err(e) => panic!("Failed to validate layer {layer}: {e:?}"),
                                    },
                                    None => false,
                                };
                                let out = owner.prove(input);
                                if matches_previous {
                                    stable_seed = Some(seed);
                                    stable_owner = Some(owner);
                                    pending_owner = None;
                                } else {
                                    pending_owner = Some(owner);
                                }
                                out
                            }
                            .unwrap_or_else(|e| panic!("Failed to prove layer {layer}: {e:?}"));
                            println!("Layer {layer} prepared and proved in {:.2} s", t_layer.elapsed().as_secs_f64());

                            report_proof_size(&out.0);
                            let mut prover = BatchStarkProver::new(config.clone())
                                .with_table_packing(params.table_packing.clone());
                            for table_config in $poseidon2_config.output_table_configs() {
                                prover.$register_fn::<$d>(table_config);
                            }
                            if !disable_recompose_npo {
                                prover.register_recompose_table::<$d>(true);
                            }
                            prover
                                .verify_all_tables::<Challenge>(&out.0)
                                .unwrap_or_else(|e| {
                                    panic!("Failed to verify layer {layer}: {e:?}")
                                });

                            output = out;
                        }

                        info!("Recursive proof verified successfully");
                        };
                        run();
                    }};
                }

                assert!(pcs_options.pcs != PcsOption::Whir, "this example is written for the FRI backend");
                if zk {
                    run_layers!(
                        ConfigWithFriParamsZk,
                        config_with_fri_params_zk(fri_params, security_level, disable_recompose_npo, 0),
                        |seed| {
                            config_with_fri_params_zk(
                                fri_params,
                                security_level,
                                disable_recompose_npo,
                                seed,
                            )
                        },
                        backend.clone(),
                        Challenge,
                        D
                    );
                } else {
                    run_layers!(
                        ConfigWithFriParams,
                        config_with_fri_params(fri_params, security_level, disable_recompose_npo),
                        |_seed| {
                            config_with_fri_params(
                                fri_params,
                                security_level,
                                disable_recompose_npo,
                            )
                        },
                        backend.clone(),
                        Challenge,
                        D
                    );
                }

            }

            #[allow(dead_code)]
            fn compute_fibonacci(n: usize) -> F {
                if n == 0 {
                    return F::ZERO;
                }
                if n == 1 {
                    return F::ONE;
                }
                let mut a = F::ZERO;
                let mut b = F::ONE;
                for _ in 2..=n {
                    let next = a + b;
                    a = b;
                    b = next;
                }
                b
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
