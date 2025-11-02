WARNING: physical memory size is smaller than virtual memory size.
WARNING: option --warmup_instructions is deprecated. Use --warmup-instructions instead.
WARNING: option --simulation_instructions is deprecated. Use --simulation-instructions instead.

*** ChampSim Multicore Out-of-Order Simulator ***
Warmup Instructions: 200000
Simulation Instructions: 500000
Number of CPUs: 1
Page size: 4096

Off-chip DRAM Size: 4 GiB Channels: 1 Width: 64-bit Data Race: 3200 MT/s
Warmup finished CPU 0 instructions: 200003 cycles: 50048 cumulative IPC: 3.996 (Simulation time: 00 hr 00 min 00 sec)
Warmup complete CPU 0 instructions: 200003 cycles: 50048 cumulative IPC: 3.996 (Simulation time: 00 hr 00 min 00 sec)
Simulation finished CPU 0 instructions: 500001 cycles: 171962 cumulative IPC: 2.908 (Simulation time: 00 hr 00 min 01 sec)
Simulation complete CPU 0 instructions: 500001 cycles: 171962 cumulative IPC: 2.908 (Simulation time: 00 hr 00 min 01 sec)

ChampSim completed all CPUs

=== Simulation ===
CPU 0 runs /home/dadak/project3/champsim/ChampSim/trace_files/400.perlbench-41B.champsimtrace.xz
Region of Interest Statistics

CPU 0 cumulative IPC: 2.908 instructions: 500001 cycles: 171962
CPU 0 Branch Prediction Accuracy: 97.61% MPKI: 4.462 Average ROB Occupancy at Mispredict: 75.63
Branch type MPKI
BRANCH_DIRECT_JUMP: 0.012
BRANCH_INDIRECT: 3.6
BRANCH_CONDITIONAL: 0.842
BRANCH_DIRECT_CALL: 0.012
BRANCH_INDIRECT_CALL: 0
BRANCH_RETURN: 0

LLC TOTAL        ACCESS:         36 HIT:          0 MISS:         36
LLC LOAD         ACCESS:         20 HIT:          0 MISS:         20
LLC RFO          ACCESS:          0 HIT:          0 MISS:          0
LLC PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
LLC WRITE        ACCESS:          0 HIT:          0 MISS:          0
LLC TRANSLATION  ACCESS:         16 HIT:          0 MISS:         16
LLC PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
LLC AVERAGE MISS LATENCY: 142.7 cycles
cpu0_DTLB TOTAL        ACCESS:     123875 HIT:     123808 MISS:         67
cpu0_DTLB LOAD         ACCESS:     123875 HIT:     123808 MISS:         67
cpu0_DTLB RFO          ACCESS:          0 HIT:          0 MISS:          0
cpu0_DTLB PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
cpu0_DTLB WRITE        ACCESS:          0 HIT:          0 MISS:          0
cpu0_DTLB TRANSLATION  ACCESS:          0 HIT:          0 MISS:          0
cpu0_DTLB PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
cpu0_DTLB AVERAGE MISS LATENCY: 98.06 cycles
cpu0_ITLB TOTAL        ACCESS:       1168 HIT:       1168 MISS:          0
cpu0_ITLB LOAD         ACCESS:       1168 HIT:       1168 MISS:          0
cpu0_ITLB RFO          ACCESS:          0 HIT:          0 MISS:          0
cpu0_ITLB PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
cpu0_ITLB WRITE        ACCESS:          0 HIT:          0 MISS:          0
cpu0_ITLB TRANSLATION  ACCESS:          0 HIT:          0 MISS:          0
cpu0_ITLB PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
cpu0_ITLB AVERAGE MISS LATENCY: -nan cycles
cpu0_L1D TOTAL        ACCESS:     163213 HIT:     163097 MISS:        116
cpu0_L1D LOAD         ACCESS:     105486 HIT:     105386 MISS:        100
cpu0_L1D RFO          ACCESS:          0 HIT:          0 MISS:          0
cpu0_L1D PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
cpu0_L1D WRITE        ACCESS:      57709 HIT:      57709 MISS:          0
cpu0_L1D TRANSLATION  ACCESS:         18 HIT:          2 MISS:         16
cpu0_L1D PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
cpu0_L1D AVERAGE MISS LATENCY: 51.9 cycles
cpu0_L1I TOTAL        ACCESS:       1342 HIT:       1342 MISS:          0
cpu0_L1I LOAD         ACCESS:       1342 HIT:       1342 MISS:          0
cpu0_L1I RFO          ACCESS:          0 HIT:          0 MISS:          0
cpu0_L1I PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
cpu0_L1I WRITE        ACCESS:          0 HIT:          0 MISS:          0
cpu0_L1I TRANSLATION  ACCESS:          0 HIT:          0 MISS:          0
cpu0_L1I PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
cpu0_L1I AVERAGE MISS LATENCY: -nan cycles
cpu0_L2C TOTAL        ACCESS:         36 HIT:          0 MISS:         36
cpu0_L2C LOAD         ACCESS:         20 HIT:          0 MISS:         20
cpu0_L2C RFO          ACCESS:          0 HIT:          0 MISS:          0
cpu0_L2C PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
cpu0_L2C WRITE        ACCESS:          0 HIT:          0 MISS:          0
cpu0_L2C TRANSLATION  ACCESS:         16 HIT:          0 MISS:         16
cpu0_L2C PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
cpu0_L2C AVERAGE MISS LATENCY: 163.7 cycles
cpu0_STLB TOTAL        ACCESS:         26 HIT:         13 MISS:         13
cpu0_STLB LOAD         ACCESS:         26 HIT:         13 MISS:         13
cpu0_STLB RFO          ACCESS:          0 HIT:          0 MISS:          0
cpu0_STLB PREFETCH     ACCESS:          0 HIT:          0 MISS:          0
cpu0_STLB WRITE        ACCESS:          0 HIT:          0 MISS:          0
cpu0_STLB TRANSLATION  ACCESS:          0 HIT:          0 MISS:          0
cpu0_STLB PREFETCH REQUESTED:          0 ISSUED:          0 USEFUL:          0 USELESS:          0
cpu0_STLB AVERAGE MISS LATENCY: 538.4 cycles

DRAM Statistics

Channel 0 RQ ROW_BUFFER_HIT:         10
  ROW_BUFFER_MISS:         26
 AVG DBUS CONGESTED CYCLE: -
WQ ROW_BUFFER_HIT: Channel 0 
  ROW_BUFFER_MISS:          0
  FULL:          0
