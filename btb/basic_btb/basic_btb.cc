
/*
 * This file implements a basic Branch Target Buffer (BTB) structure.
 * It uses a set-associative BTB to predict the targets of non-return branches,
 * and it uses a small Return Address Stack (RAS) to predict the target of
 * returns.
 */

#include <algorithm>
#include <bitset>
#include <deque>
#include <map>

#include "msl/lru_table.h"
#include "msl/rand_table.h"
#include "ooo_cpu.h"
#include <iostream>
#include "prince/prince_ref.hh"
#define HIERBTB
#define INST_SIZE_OFFSET 2

namespace
{
enum class branch_info {
  INDIRECT,
  RETURN,
  ALWAYS_TAKEN,
  CONDITIONAL,
};

//constexpr std::size_t L1BTB_SET = 512;
//constexpr std::size_t L1BTB_SET = 1;
//constexpr std::size_t L1BTB_WAY = 16384;
constexpr std::size_t L1BTB_SET = 256;
constexpr std::size_t L1BTB_WAY = 6;
constexpr std::size_t L2BTB_SET = 1024;
constexpr std::size_t L2BTB_WAY = 7;


constexpr std::size_t TOTAL_EVICTION = 255959;
constexpr std::size_t TOTAL_ACCESS = 14000;
// In my simulation, the cipher length is lg2(L1BTB_SET)+2. Since last
// two bits are ignored for the index computation, there is no harm

constexpr std::size_t BTB_INDIRECT_SIZE = 4096;
constexpr std::size_t RAS_SIZE = 64;
constexpr std::size_t CALL_SIZE_TRACKERS = 1024;


struct btb_entry_t {
  uint64_t ip_tag = 0;
  uint64_t target = 0;
  branch_info type = branch_info::ALWAYS_TAKEN;
  
  uint64_t orig_ip_tag = 0;
  //auto index() const { return ip_tag >> 2; }
  //auto tag() const { return ip_tag >> 2; }
  
  // parameterize INST_SIZE_OFFSET
  auto index() const { return ip_tag >> INST_SIZE_OFFSET; }
  auto tag() const { return ip_tag >> INST_SIZE_OFFSET; }
  //auto index() const { return ip_tag; }
  //auto tag() const { return ip_tag; }
};


std::map<O3_CPU*, champsim::msl::rand_table<btb_entry_t>> L1BTB;
std::map<O3_CPU*, champsim::msl::rand_table<btb_entry_t>> L2BTB;
std::map<O3_CPU*, std::array<uint64_t, BTB_INDIRECT_SIZE>> INDIRECT_BTB;
std::map<O3_CPU*, std::bitset<champsim::lg2(BTB_INDIRECT_SIZE)>> CONDITIONAL_HISTORY;
std::map<O3_CPU*, std::deque<uint64_t>> RAS;


/*
 * The following structure identifies the size of call instructions so we can
 * find the target for a call's return, since calls may have different sizes.
 */
std::map<O3_CPU*, std::array<uint64_t, CALL_SIZE_TRACKERS>> CALL_SIZE;

} // namespace

void O3_CPU::initialize_btb()
{
  ::L1BTB.insert({this, champsim::msl::rand_table<btb_entry_t>{L1BTB_SET, L1BTB_WAY, 1}});
  ::L2BTB.insert({this, champsim::msl::rand_table<btb_entry_t>{L2BTB_SET, L2BTB_WAY, 2}});
  std::fill(std::begin(::INDIRECT_BTB[this]), std::end(::INDIRECT_BTB[this]), 0);
  std::fill(std::begin(::CALL_SIZE[this]), std::end(::CALL_SIZE[this]), 4);
  ::CONDITIONAL_HISTORY[this] = 0;
  
  // if you want to change the L2BTB_SET, please update the tag function 
  // in the rand_table.h, also update the assertion section in the btb_prediction 
  // function
  //
  assert (L2BTB_SET == 1024);
}


uint64_t O3_CPU::ras_prediction(uint64_t ip) {

    if (std::empty(::RAS[this])) {
        //printf ("missing return in the RAS \n");
        return 0;
    }

    // peek at the top of the RAS and adjust for the size of the call instr
    auto target = ::RAS[this].back();
    auto size = ::CALL_SIZE[this][target % std::size(::CALL_SIZE[this])];

    return target + size;

}

uint64_t O3_CPU::ibt_prediction(uint64_t ip) {

    auto hash = (ip >> 2) ^ ::CONDITIONAL_HISTORY[this].to_ullong();
    //printf ("Indirect Branch \n");
    return ::INDIRECT_BTB[this][hash % std::size(::INDIRECT_BTB[this])];

}

std::tuple<uint64_t, uint8_t, uint8_t> O3_CPU::btb_prediction(uint64_t ip, int& index_collision, int& tag_collision)
{
  
  bool L1_BTB_hit = false;
 
  auto btb_entry = ::L1BTB.at(this).check_hit({ip, 0, ::branch_info::ALWAYS_TAKEN});
  if (btb_entry.has_value())
        L1_BTB_hit = true;
  uint64_t L2_ip = ip;
  // use BTB for all other branches + direct calls
  uint8_t btbLoc = 0;

  // no prediction for this IP
  // In case of the OTP cache miss, it could be a 
  // L1_BTB_hit 
  // for the baseline (without encryption), it will always be a OTP cache miss
  // For the baseline, OTP_Cache_hit is set to true so the second condition 
  // will always be false
  if (!L1_BTB_hit) {
    // check the L2 BTB
    #ifdef HIERBTB
	    btb_entry = ::L2BTB.at(this).check_hit({L2_ip, 0, ::branch_info::ALWAYS_TAKEN});
	    if (!btb_entry.has_value()) {
		      // reset phase on both the L1 and L2 miss
		      return {0, false, btbLoc};
	    } else {
			  btbLoc = 2;
	    }
    #else
        return {0, false, btbLoc};
    #endif
  } else 
      btbLoc = 1;
    
  //if (!is_branch) {
  //	std::cout << " hit entry no branch " << btb_entry->ip_tag <<  " " << ip << std::endl;
  //}
  int shift;
  if (btbLoc == 2) { 
	  shift = champsim::lg2(L2BTB_SET);
  	  uint64_t X1 = (btb_entry->tag() >> shift) & 0xFFFF;
	  uint64_t X2 = (btb_entry->tag() >> (shift+16)) & 0xFFFF;
	  uint64_t X3 = (ip >> (shift+INST_SIZE_OFFSET)) & 0xFFFF;
	  uint64_t X4 = (ip >> (shift+(INST_SIZE_OFFSET+16))) & 0xFFFF;
  	  assert ((X1^X2) == (X3^X4));
  
  } else if (btbLoc == 1) {
	  uint64_t btb_index_width = champsim::lg2(L1BTB_SET);
  	  uint64_t lower_pc_bit_width = 10-btb_index_width;
  	  
	  uint64_t X1 = (btb_entry->tag() >> 10) & 0xFFFF;
  	  uint64_t X2 = (btb_entry->tag() >> (10+16)) & 0xFFFF;
  	  uint64_t tag1 = (btb_entry->tag() >> btb_index_width) & ((1<< lower_pc_bit_width)-1);
	  tag1 = tag1 | ((X1 ^ X2) << lower_pc_bit_width);
	  
  	  //////
	  uint64_t X3 = (ip >> (10+INST_SIZE_OFFSET)) & 0xFFFF;
  	  uint64_t X4 = (ip >> (10+16+INST_SIZE_OFFSET)) & 0xFFFF;
  	  uint64_t tag2 = (ip >> (btb_index_width+INST_SIZE_OFFSET)) & ((1<< lower_pc_bit_width)-1);
	  tag2 = tag2 | ((X3 ^ X4) << lower_pc_bit_width);
  	  assert (tag1 == tag2); 
  } else 
	  assert (false);

  //std::cout << " hit entry " << btb_entry->ip_tag <<  " " << ip << std::endl; 
  uint64_t mask = ((1 << shift)-1) << INST_SIZE_OFFSET;
  assert ((btb_entry->ip_tag & mask) == (ip & mask));
  
  if (btb_entry->ip_tag != ip) {
  	tag_collision = 1;
  } 

  //printf ("branch info %lu %lu %d \n", btb_entry->ip_tag, btb_entry->target,  btb_entry->type);
  if (btb_entry->type == ::branch_info::RETURN) {
    
    //printf ("I am here \n");
    if (std::empty(::RAS[this])) {
	return {0, true, btbLoc};
    }

    // peek at the top of the RAS and adjust for the size of the call instr
    auto target = ::RAS[this].back();
    auto size = ::CALL_SIZE[this][target % std::size(::CALL_SIZE[this])];

    return {target + size, true, btbLoc};
  }

  if (btb_entry->type == ::branch_info::INDIRECT) {
    auto hash = (ip >> 2) ^ ::CONDITIONAL_HISTORY[this].to_ullong();
    //printf ("Indirect Branch \n");
    return {::INDIRECT_BTB[this][hash % std::size(::INDIRECT_BTB[this])], true, btbLoc};
  }

  return {btb_entry->target, btb_entry->type != ::branch_info::CONDITIONAL, btbLoc};
}

void O3_CPU::invalidate_btb(uint64_t ip) {

  // since L1HYBP_OFFSET has extra to added, we need to substract it for
  // the pad computation
  //assert (false);
  auto opt_entry_L1 = ::L1BTB.at(this).check_hit({ip, 0, ::branch_info::ALWAYS_TAKEN});
  auto opt_entry_L2 = ::L2BTB.at(this).check_hit({ip, 0, ::branch_info::ALWAYS_TAKEN});
  
  // Exclusive BTB, only one btb will have the entry
  
  assert (opt_entry_L1.has_value() ^ opt_entry_L2.has_value());

  if (opt_entry_L1.has_value()) {
        ::L1BTB.at(this).invalidate(opt_entry_L1.value());
  }

  if (opt_entry_L2.has_value()) {
        ::L2BTB.at(this).invalidate(opt_entry_L2.value());
  }

}

void O3_CPU::update_btb(uint64_t ip, uint64_t branch_target, uint8_t taken, uint8_t branch_type)
{
  // add something to the RAS
  if (branch_type == BRANCH_DIRECT_CALL || branch_type == BRANCH_INDIRECT_CALL) {
    RAS[this].push_back(ip);
    if (std::size(RAS[this]) > RAS_SIZE)
      RAS[this].pop_front();
  }

  // updates for indirect branches
  if ((branch_type == BRANCH_INDIRECT) || (branch_type == BRANCH_INDIRECT_CALL)) {
    auto hash = (ip >> 2) ^ ::CONDITIONAL_HISTORY[this].to_ullong();
    ::INDIRECT_BTB[this][hash % std::size(::INDIRECT_BTB[this])] = branch_target;
  }

  if ((branch_type == BRANCH_CONDITIONAL) || (branch_type == BRANCH_OTHER)) {
    ::CONDITIONAL_HISTORY[this] <<= 1;
    ::CONDITIONAL_HISTORY[this].set(0, taken);
  }

  if (branch_type == BRANCH_RETURN && !std::empty(::RAS[this])) {
    // recalibrate call-return offset if our return prediction got us close, but not exact
    auto call_ip = ::RAS[this].back();
    ::RAS[this].pop_back();

    auto estimated_call_instr_size = (call_ip > branch_target) ? call_ip - branch_target : branch_target - call_ip;
    if (estimated_call_instr_size <= 10) {
      ::CALL_SIZE[this][call_ip % std::size(::CALL_SIZE[this])] = estimated_call_instr_size;
    }
  }

  // update btb entry
  auto type = ::branch_info::ALWAYS_TAKEN;
  if ((branch_type == BRANCH_INDIRECT) || (branch_type == BRANCH_INDIRECT_CALL))
    type = ::branch_info::INDIRECT;
  else if (branch_type == BRANCH_RETURN)
    type = ::branch_info::RETURN;
  else if ((branch_type == BRANCH_CONDITIONAL) || (branch_type == BRANCH_OTHER))
    type = ::branch_info::CONDITIONAL;
   #ifdef FLUSH_BASED
  	total_accesses++;
        if (total_accesses==TOTAL_ACCESS) {
                  L1BTB.at(this).invalidate_all();
                  total_accesses=0;
                  //std::cout << " Flushing the BTB " << " current nonce " << ::nonce << std::endl;
         }
   #endif
   
   uint64_t L2_ip = ip;

  auto opt_entry = ::L1BTB.at(this).check_hit({ip, branch_target, type});

/*
  if (opt_entry.has_value()) {
    opt_entry->type = type;
    opt_entry->ip_tag = ip;
    if (branch_target != 0)
      opt_entry->target = branch_target;
  } 
*/
  //printf ("Inserting into L1 branch info %lu %lu %d index %d \n", ip, branch_target, type, ((ip>>2) & 0xFF));

  if (branch_target != 0) {
	  //auto evicted_entry = ::L1BTB.at(this).fill(opt_entry.value_or(::btb_entry_t{ip, branch_target, type}));
	  //::L1BTB.at(this).fill(opt_entry.value_or(::btb_entry_t{ip, branch_target, type}));
    ::L1BTB.at(this).fill(::btb_entry_t{ip, branch_target, type});
    #ifdef HIERBTB
        auto opt_entry_L2 = ::L2BTB.at(this).check_hit({L2_ip, branch_target, type});
        if (opt_entry_L2.has_value()) {
          	  ::L2BTB.at(this).invalidate_modif(*opt_entry_L2);
        }
        if (::L1BTB.at(this).invalidated) {
  		      auto evicted_entry = ::L1BTB.at(this).evicted_data;
	 	        ::L2BTB.at(this).fill(evicted_entry);
        }
    #endif
  }
}
