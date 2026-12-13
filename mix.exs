# Build-phase dependency notes (fill phase, nothing declared yet):
# - gen_stage: backpressure pipeline (MatrixProducer / MatrixConsumer)
# - broadway: pipeline ingestion on top of GenStage
# - rustler: native Rust NIFs for the illuminati_dark_web_monitoring crate
