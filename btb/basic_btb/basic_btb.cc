//*
// * This file implements a basic Branch Target Buffer (BTB) structure.
// * It uses a set-associative BTB to predict the targets of non-return branches,
// * and it uses a small Return Address Stack (RAS) to predict the target of
// * returns.

#include <algorithm>
#include <bitset>
#include <deque>
#include <map>
#include <random>
#include <cstdint>

#include "msl/lru_table.h"
#include "msl/rand_table.h"
#include "ooo_cpu.h"
#include <iostream>
#include "prince/prince_ref.hh"
#include <cmath>

#define USEOTPCACHE
#define HIER_RANDOMCACHESIZE
// enables eviction of a entry from the 
// preceding phase
#define OPTIMIZATION1
// enables prediction using the shadow 
// tag array 
#define OPTIMIZATION2
// added additional delay for the shadow tag hit
#define OPTIMIZATION3
#define L2_RANDOMIZED

// IMPORTANT
// If you disable this flag, please update
// rand_table.h file
#define MSB_TAG_BUF_FOR_L2

#define PRINCE_CIPHER
//#define DEBUG
#define FASTER_ATTACK_PROT
#define ENABLE_BTB_FLUSH
//#define ENABLE_L2_BTB_FLUSH

// set the offset to 2, when you run spec checkpoints
#define INST_SIZE_OFFSET 2

namespace
{
enum class branch_info {
  INDIRECT,
  RETURN,
  ALWAYS_TAKEN,
  CONDITIONAL,
};


//constexpr std::size_t L1BTB_SET = 256;
constexpr std::size_t L1BTB_SET = 256;
constexpr std::size_t L1BTB_WAY = 6;
constexpr std::size_t L2BTB_SET = 1024;
constexpr std::size_t L2BTB_WAY = 7;
#ifdef HIER_RANDOMCACHESIZE
constexpr std::size_t L1RCPB_FOR_L1BTB_SET = 16;
constexpr std::size_t L1RCPB_FOR_L1BTB_WAY = 1;
//constexpr std::size_t L2RCPB_FOR_L1BTB_SET = 1;
//constexpr std::size_t L2RCPB_FOR_L1BTB_WAY = 448;
constexpr std::size_t L2RCPB_FOR_L1BTB_SET = 64;
constexpr std::size_t L2RCPB_FOR_L1BTB_WAY = 8;
constexpr std::size_t L2RCPB_FOR_L1BTB_INDEX_WIDTH = champsim::lg2(L2RCPB_FOR_L1BTB_SET);


//constexpr std::size_t L1BTB_TAG0_START_POS = champsim::lg2(L1BTB_SET)+2;
constexpr std::size_t L1BTB_TAG0_START_POS = champsim::lg2(L1BTB_SET)+INST_SIZE_OFFSET;
constexpr std::size_t L1BTB_TAG1_START_POS = 21;
constexpr std::size_t L1BTB_TAG0_WIDTH = L1BTB_TAG1_START_POS-L1BTB_TAG0_START_POS;
constexpr std::size_t L1BTB_TAG1_WIDTH = 8;
constexpr std::size_t L1BTB_TAG2_START_POS = L1BTB_TAG1_START_POS+L1BTB_TAG1_WIDTH;

//constexpr std::size_t L2BTB_TAG0_START_POS = champsim::lg2(L2BTB_SET)+2;
constexpr std::size_t L2BTB_TAG0_START_POS = champsim::lg2(L2BTB_SET)+INST_SIZE_OFFSET;
constexpr std::size_t L2BTB_TAG0_WIDTH = L1BTB_TAG1_START_POS-L2BTB_TAG0_START_POS;

constexpr std::size_t L1BTB_TAG1_BUF_WAY = 32;
constexpr std::size_t L1BTB_TAG2_BUF_WAY = 8;

constexpr std::size_t L1BTB_TAG1_INDEX_WIDTH = champsim::lg2(L1BTB_TAG1_BUF_WAY);
constexpr std::size_t L1BTB_TAG2_INDEX_WIDTH = champsim::lg2(L1BTB_TAG2_BUF_WAY);


	#ifdef L2_RANDOMIZED
			constexpr std::size_t L1RCPB_FOR_L2BTB_SET = 16;
			constexpr std::size_t L1RCPB_FOR_L2BTB_WAY = 1;
			constexpr std::size_t L2RCPB_FOR_L2BTB_SET = 64;
			constexpr std::size_t L2RCPB_FOR_L2BTB_WAY = 8;
			constexpr std::size_t L2RCPB_FOR_L2BTB_INDEX_WIDTH = champsim::lg2(L2RCPB_FOR_L2BTB_SET);
	#endif
#endif
// For Fast attack prevention
constexpr std::size_t TOTAL_ACCESS = 18432;
constexpr std::size_t TOTAL_L1_ACCESS_NEEDED_L2 = 3000000;
//constexpr std::size_t L2BTB_WAY = 16;
constexpr std::size_t MAX_PHASE = 3;
constexpr std::size_t TOTAL_EVICTION = 16803;
constexpr std::size_t BTB_FLUSH_PERIOD = 256;
//constexpr std::size_t BTB_FLUSH_PERIOD = 4;
// In my simulation, the cipher length is lg2(L1BTB_SET)+2. Since last
// two bits are ignored for the index computation, there is no harm
//constexpr std::size_t REGION_OFFSET = champsim::lg2(L1BTB_SET)+2;
//constexpr std::size_t REGION_OFFSET_L2 = champsim::lg2(L2BTB_SET)+2;
constexpr std::size_t REGION_OFFSET = champsim::lg2(L1BTB_SET)+ INST_SIZE_OFFSET;
constexpr std::size_t REGION_OFFSET_L2 = champsim::lg2(L2BTB_SET)+ INST_SIZE_OFFSET;


constexpr std::size_t BTB_INDIRECT_SIZE = 4096;
constexpr std::size_t RAS_SIZE = 64;
constexpr std::size_t CALL_SIZE_TRACKERS = 1024;
constexpr std::size_t MRM_SET = 16384;
constexpr std::size_t HYBP_OFFSET = champsim::lg2(L2BTB_SET);
//constexpr std::size_t MRM_WAY = 8;

struct btb_entry_t {
  uint64_t ip_tag = 0;
  uint64_t target = 0;
  branch_info type = branch_info::ALWAYS_TAKEN;
  
  #ifdef FASTER_ATTACK_PROT
	 uint64_t phase=0;
  #endif
  uint64_t full_tag = 0;
  uint64_t orig_ip_tag = 0;

  //auto index() const { return ip_tag >> 2; }
  //auto tag() const { return ip_tag >> 2; }
  auto index() const { return ip_tag >> INST_SIZE_OFFSET; }
  auto tag() const { return ip_tag >> INST_SIZE_OFFSET; }
};

struct OTPCacheEntry {
   uint64_t rand_tag=0;
   uint64_t cipher = 0;
   #ifdef FASTER_ATTACK_PROT
     uint64_t prev_cipher = 0;
	 uint64_t phase=0;
   #endif
   uint64_t orig_tag=0;
   auto tag() const { return rand_tag; }
   auto index() const { return rand_tag; }
};

struct miss_entry_t {
  uint64_t ip_tag = 0;
  auto index() const { return ip_tag >> 2; }
  auto tag() const { return ip_tag >> 2; }
};


std::map<O3_CPU*, champsim::msl::rand_table<btb_entry_t>> L1BTB;
std::map<O3_CPU*, champsim::msl::rand_table<btb_entry_t>> L2BTB;

std::map<O3_CPU*, champsim::msl::lru_table<btb_entry_t>> L1BTB_TAG1_BUF;
std::map<O3_CPU*, champsim::msl::lru_table<btb_entry_t>> L1BTB_TAG2_BUF;

std::map<O3_CPU*, std::array<uint64_t, BTB_INDIRECT_SIZE>> INDIRECT_BTB;
std::map<O3_CPU*, std::bitset<champsim::lg2(BTB_INDIRECT_SIZE)>> CONDITIONAL_HISTORY;
std::map<O3_CPU*, std::deque<uint64_t>> RAS;
std::map<O3_CPU*, champsim::msl::lru_table<miss_entry_t>> MRM;
std::map<O3_CPU*, champsim::msl::lru_table<OTPCacheEntry>> L1RCPB_FOR_L1BTB;
#ifdef L2_RANDOMIZED
	std::map<O3_CPU*, champsim::msl::lru_table<OTPCacheEntry>> L1RCPB_FOR_L2BTB;
#endif
#ifdef HIER_RANDOMCACHESIZE
	std::map<O3_CPU*, champsim::msl::lru_table<OTPCacheEntry>> L2RCPB_FOR_L1BTB;
	#ifdef L2_RANDOMIZED
		std::map<O3_CPU*, champsim::msl::lru_table<OTPCacheEntry>> L2RCPB_FOR_L2BTB;
	#endif
#endif

#ifdef HYBP
std::map<O3_CPU*, champsim::msl::lru_table<OTPCacheEntry>> L2BTBINDEXCACHE;
#endif
#ifdef HYBPFAKE
std::map<O3_CPU*, champsim::msl::lru_table<OTPCacheEntry>> L2BTBINDEXCACHEFAKE;
#endif
/*
 * The following structure identifies the size of call instructions so we can
 * find the target for a call's return, since calls may have different sizes.
 */
std::map<O3_CPU*, std::array<uint64_t, CALL_SIZE_TRACKERS>> CALL_SIZE;

void uint64_to_bytevec(uint64_t  input, uint8_t output[8]){
      uint8_t* input_le = (uint8_t*)&input;
      for(int i=0; i<8; i++){
        output[i] = input_le[7-i];
      }
}

uint64_t bytevec_to_uint64(uint8_t input[8]){
     uint64_t output;
     uint8_t* output_le = (uint8_t*)&output;
     for(int i=0; i<8; i++){
       output_le[i] = input[7-i];
     }
      return output;
}


uint8_t key[8];
uint64_t k0 = 0x0011223344556677;

#ifdef FASTER_ATTACK_PROT
	uint64_t total_accesses;
	uint64_t cur_phase;
#endif

#ifdef FASTER_ATTACK_PROT
	uint64_t cur_k;
	uint64_t prev_k;
	uint8_t cur_key[8];
	uint8_t prev_key[8];
	std::random_device rd;
	//std::mt19937_64 gen(rd());
	// for reproducability
	std::mt19937_64 gen(257347117);
	std::uniform_int_distribution<uint64_t> dis;
	#ifdef L2_RANDOMIZED
		uint64_t cur_k_L2;
		uint8_t cur_key_L2[8];
	#endif
#endif 
#ifdef HIER_RANDOMCACHESIZE
	bool L2_has_otp;
	bool l2_rp_cache_has_opt_l2_btb_enc;
#endif
#ifdef ENABLE_BTB_FLUSH
	uint64_t total_reencryption;
#endif
#ifdef ENABLE_L2_BTB_FLUSH
	uint64_t total_l1_access;
#endif
} // namespace

void O3_CPU::initialize_btb()
{
  ::L1BTB.insert({this, champsim::msl::rand_table<btb_entry_t>{L1BTB_SET, L1BTB_WAY,1}});
  ::L2BTB.insert({this, champsim::msl::rand_table<btb_entry_t>{L2BTB_SET, L2BTB_WAY,2}});

  ::L1BTB_TAG1_BUF.insert({this, champsim::msl::lru_table<btb_entry_t>{1, L1BTB_TAG1_BUF_WAY}});
  ::L1BTB_TAG2_BUF.insert({this, champsim::msl::lru_table<btb_entry_t>{1, L1BTB_TAG2_BUF_WAY}});
 
  ::L1BTB.at(this).invalidate_all();
  ::L2BTB.at(this).invalidate_all();
  std::fill(std::begin(::INDIRECT_BTB[this]), std::end(::INDIRECT_BTB[this]), 0);
  std::fill(std::begin(::CALL_SIZE[this]), std::end(::CALL_SIZE[this]), 4);
  ::CONDITIONAL_HISTORY[this] = 0;
  ::MRM.insert({this, champsim::msl::lru_table<miss_entry_t>{1, MRM_SET}});
  #ifdef USEOTPCACHE
        #ifdef HIER_RANDOMCACHESIZE
		::L1RCPB_FOR_L1BTB.insert({this, champsim::msl::lru_table<OTPCacheEntry>{L1RCPB_FOR_L1BTB_SET, L1RCPB_FOR_L1BTB_WAY}});
		::L2RCPB_FOR_L1BTB.insert({this, champsim::msl::lru_table<OTPCacheEntry>{L2RCPB_FOR_L1BTB_SET, L2RCPB_FOR_L1BTB_WAY}});
		::L1RCPB_FOR_L1BTB.at(this).invalidate_all();
		::L2RCPB_FOR_L1BTB.at(this).invalidate_all();
		
		#ifdef L2_RANDOMIZED
				::L1RCPB_FOR_L2BTB.insert({this, champsim::msl::lru_table<OTPCacheEntry>{L1RCPB_FOR_L2BTB_SET, L1RCPB_FOR_L2BTB_WAY}});
				::L2RCPB_FOR_L2BTB.insert({this, champsim::msl::lru_table<OTPCacheEntry>{L2RCPB_FOR_L2BTB_SET, L2RCPB_FOR_L2BTB_WAY}});
				::L1RCPB_FOR_L2BTB.at(this).invalidate_all();
				::L2RCPB_FOR_L2BTB.at(this).invalidate_all();
		#endif
	#endif
  #endif
  #ifdef PRINCE_CIPHER
  ::uint64_to_bytevec(::k0,::key);
  #endif
  #ifdef FASTER_ATTACK_PROT
        total_accesses = 0;
		cur_k = dis(gen);
		prev_k = cur_k;
		//cur_k = k0;
		//std::cout << " std::hex " << cur_k << std::endl;
		::uint64_to_bytevec(::cur_k,::cur_key);
		::uint64_to_bytevec(::cur_k,::prev_key);
		cur_phase=0;

		#ifdef L2_RANDOMIZED
				uint64_t cur_k_L2 = dis(gen);
				uint8_t cur_key_L2[8];
		#endif

  #endif

  #ifdef ENABLE_BTB_FLUSH
        total_reencryption = 0;
  #endif

  #ifdef ENABLE_L2_BTB_FLUSH
	uint64_t total_l1_access = 0;
#endif

}

uint64_t get_cipher(std::optional <OTPCacheEntry> ipRandCache_entry, uint64_t ipRandCache, bool key_updated, uint32_t region_offset) {
     /*uint64_t cipher = 0; 
     if (key_updated || !ipRandCache_entry.has_value()) {
     #ifdef FAKECIPHER
         cipher = ipRandCache & ((1 << REGION_OFFSET) - 1 );
     #endif
     //printf ("inserting for ipRandCache %lu \n", ipRandCache);
     #ifdef PRINCE_CIPHER
         uint8_t plaintext[8];
         uint8_t ciphertext[8];
         uint64_t origipRandCache = ipRandCache; 
         #ifdef ENABLE_NONCE
              ::nonce +=1;
	      #ifdef NEW_IV
	      	ipRandCache = ::nonce;
	      #else
                ipRandCache = ipRandCache | (::nonce << (48-REGION_OFFSET));
	      #endif
         #endif
         //std::cout << " ::nonce " << ::nonce << std::endl; 
	 	::uint64_to_bytevec(ipRandCache,plaintext);
	 	 #ifdef FASTER_ATTACK_PROT
		 	prince_encrypt(plaintext, cur_key, ciphertext);
		 #else
         	prince_encrypt(plaintext,::key,ciphertext);
		 #endif
         cipher = ::bytevec_to_uint64(cipherteserver_026.champsimtrace.xz.out_1xt) & ((1 << region_offset) - 1 );
         //printf ("inserting cipher %lu for orig rand %lu ipRandCache %lu nonce %lu \n", cipher, origipRandCache, ipRandCache, nonce);
     	#endif
      	} else {
	 		cipher = ipRandCache_entry->cipher;
      	}
      	return cipher;*/
		return 0;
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

uint64_t O3_CPU::get_cur_cipher(uint64_t region, uint64_t key, uint32_t region_offset) {
	 	uint8_t plaintext[8];
        uint8_t ciphertext[8];
		uint8_t my_key[16];
		for (int i=8;i<16;i++)
			my_key[i] = 0;
		::uint64_to_bytevec(key,my_key);

		::uint64_to_bytevec(region,plaintext);
		prince_encrypt(plaintext, my_key, ciphertext);
		uint64_t cipher0 = ::bytevec_to_uint64(ciphertext) & ((1 << region_offset) - 1 );
		assert ((cipher0 >> region_offset) == 0);
		//std::cout << ipRandCache << " " << " key " << key << " " << ::bytevec_to_uint64(ciphertext) << std::endl;
		return cipher0;
}

std::pair <uint64_t,uint64_t> O3_CPU::get_ciphers(uint64_t region, uint64_t cur_key, uint64_t prev_key) {
		return {this->get_cur_cipher(region,cur_key,REGION_OFFSET), this->get_cur_cipher(region,prev_key,REGION_OFFSET)};
}

bool O3_CPU::L2_otp_cache_hit(uint64_t ip) {
		#ifdef HIER_RANDOMCACHESIZE
			return L2_has_otp;
		#else
			return false;
		#endif
}

bool O3_CPU::L1_otp_cache_hit(uint64_t ip) {
      #ifdef HIER_RANDOMCACHESIZE
	  		L2_has_otp = false;
            uint64_t region_L1BTB = ip >> (REGION_OFFSET);
            auto L1RCP_entry_L1BTB = ::L1RCPB_FOR_L1BTB.at(this).check_hit({region_L1BTB,0, 0, 0});
            if (L1RCP_entry_L1BTB.has_value()) {
      	      // asserting that the same entry does not
      	      // exist in the L2_OTP_CACHE
      	      assert(!(::L2RCPB_FOR_L1BTB.at(this).check_hit({region_L1BTB,0, 0, 0})));
			  return true;
            }
            
			// comprsd_tag
			uint64_t index = region_L1BTB & ((1 << L2RCPB_FOR_L1BTB_INDEX_WIDTH) - 1);
			uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache(region_L1BTB, REGION_OFFSET,L2RCPB_FOR_L1BTB_INDEX_WIDTH)) << L2RCPB_FOR_L1BTB_INDEX_WIDTH) | index;
            // check whether the entry exist in L2

            auto L2RCP_entry_L1BTB = ::L2RCPB_FOR_L1BTB.at(this).check_hit({comprsd_ip,0, 0, 0});
            // if L2 entry exist it swap with the evicted L1 entry 
            //			std::cout << " checking l2 " << std::endl;
            if (L2RCP_entry_L1BTB.has_value()) {
				::L2RCPB_FOR_L1BTB.at(this).invalidate_modif(*L2RCP_entry_L1BTB);
				//if (L2RCP_entry_L1BTB->phase==cur_phase) {
					L2_has_otp = true;
					// std::cout << " l2 has value " << std::endl;
            		
					// std::cout << " ip_tag " << L2RCP_entry_L1BTB.value().tag() << std::endl;
					uint64_t orig_ip = ((this->get_orig_tag_otp_cache(comprsd_ip, REGION_OFFSET,L2RCPB_FOR_L1BTB_INDEX_WIDTH)) << L2RCPB_FOR_L1BTB_INDEX_WIDTH) | index;
					assert (orig_ip == L2RCP_entry_L1BTB.value().orig_tag);
					
					// need to add full tag to the L1RCPB
					L2RCP_entry_L1BTB.value().rand_tag = orig_ip;
      				::L1RCPB_FOR_L1BTB.at(this).fill(L2RCP_entry_L1BTB.value());
					if (::L1RCPB_FOR_L1BTB.at(this).invalidated) {
						
						auto L1_evicted_entry = ::L1RCPB_FOR_L1BTB.at(this).evicted_data;
						uint64_t index = L1_evicted_entry.rand_tag & ((1 << L2RCPB_FOR_L1BTB_INDEX_WIDTH) - 1);
						uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache(L1_evicted_entry.rand_tag, REGION_OFFSET,L2RCPB_FOR_L1BTB_INDEX_WIDTH)) << L2RCPB_FOR_L1BTB_INDEX_WIDTH) | index;
						L1_evicted_entry.orig_tag = L1_evicted_entry.rand_tag;
      					L1_evicted_entry.rand_tag =  comprsd_ip;
						
      					assert (!(::L2RCPB_FOR_L1BTB.at(this).check_hit(L1_evicted_entry)));
      					::L2RCPB_FOR_L1BTB.at(this).fill(L1_evicted_entry);
      				}
				//}
				
            }

			if (!L2_has_otp) {
				std::pair <uint64_t,uint64_t> ciphers = this->get_ciphers(region_L1BTB, cur_k, prev_k);
            	::L1RCPB_FOR_L1BTB.at(this).fill(::OTPCacheEntry{region_L1BTB, ciphers.first, ciphers.second,cur_phase});
				if (L2RCP_entry_L1BTB.has_value()) {
					if (L2RCP_entry_L1BTB->phase==(cur_phase-1))
						assert(L2RCP_entry_L1BTB->cipher == ciphers.second);
				}
      			if (::L1RCPB_FOR_L1BTB.at(this).invalidated) {
      				auto L1_evicted_entry = ::L1RCPB_FOR_L1BTB.at(this).evicted_data;
					
					uint64_t index =  L1_evicted_entry.rand_tag & ((1 << L2RCPB_FOR_L1BTB_INDEX_WIDTH) - 1);
					uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache( L1_evicted_entry.rand_tag, REGION_OFFSET,L2RCPB_FOR_L1BTB_INDEX_WIDTH)) << L2RCPB_FOR_L1BTB_INDEX_WIDTH) | index;
					L1_evicted_entry.orig_tag = L1_evicted_entry.rand_tag;
					L1_evicted_entry.rand_tag =  comprsd_ip;
      			
			assert (!(::L2RCPB_FOR_L1BTB.at(this).check_hit(L1_evicted_entry)));
      				::L2RCPB_FOR_L1BTB.at(this).fill(L1_evicted_entry);
      			}
			}
      #endif
      return false;
}

bool O3_CPU::L2_rp_cache_hit_for_l2BTB(uint64_t ip) {
		#ifdef HIER_RANDOMCACHESIZE
			return l2_rp_cache_has_opt_l2_btb_enc;
		#else
			return false;
		#endif
}

bool O3_CPU::L1_rp_cache_hit_for_l2BTB(uint64_t ip) {
      #ifdef HIER_RANDOMCACHESIZE
	  		l2_rp_cache_has_opt_l2_btb_enc = false;
            uint64_t region_L2BTB = ip >> (REGION_OFFSET_L2);
            auto L1RCP_entry_L2BTB = ::L1RCPB_FOR_L2BTB.at(this).check_hit({region_L2BTB,0, 0, 0});
            if (L1RCP_entry_L2BTB.has_value()) {
      	      // asserting that the same entry does not
      	      // exist in the L2_OTP_CACHE
      	      assert(!(::L2RCPB_FOR_L2BTB.at(this).check_hit({region_L2BTB,0, 0, 0})));
			  return true;
            }
            
			uint64_t index = region_L2BTB & ((1 << L2RCPB_FOR_L2BTB_INDEX_WIDTH) - 1);
			uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache(region_L2BTB, REGION_OFFSET_L2,L2RCPB_FOR_L2BTB_INDEX_WIDTH)) << L2RCPB_FOR_L2BTB_INDEX_WIDTH) | index;
            // check whether the entry exist in L2
			//printf ("compressed_index %lu %lu \n", comprsd_ip, region_L2BTB);
            auto L2RCP_entry_L2BTB = ::L2RCPB_FOR_L2BTB.at(this).check_hit({comprsd_ip,0, 0, 0});

            // check whether the entry exist in L2
            //auto L2RCP_entry_L2BTB = ::L2RCPB_FOR_L2BTB.at(this).check_hit({region_L2BTB,0, 0, 0});
            // if L2 entry exist it swap with the evicted L1 entry 
            //			std::cout << " checking l2 " << std::endl;
            if (L2RCP_entry_L2BTB.has_value()) {

				//if (L2RCP_entry_L2BTB->phase==cur_phase) {

					l2_rp_cache_has_opt_l2_btb_enc = true;
					::L2RCPB_FOR_L2BTB.at(this).invalidate_modif(L2RCP_entry_L2BTB.value());
					// std::cout << " l2 has value " << std::endl;
            		uint64_t orig_ip = ((this->get_orig_tag_otp_cache(comprsd_ip, REGION_OFFSET_L2,L2RCPB_FOR_L2BTB_INDEX_WIDTH)) << L2RCPB_FOR_L2BTB_INDEX_WIDTH) | index;
					assert (orig_ip == L2RCP_entry_L2BTB.value().orig_tag);
					L2RCP_entry_L2BTB.value().rand_tag = orig_ip;
					// std::cout << " ip_tag " << L2RCP_entry_L2BTB.value().tag() << std::endl;
      				::L1RCPB_FOR_L2BTB.at(this).fill(L2RCP_entry_L2BTB.value());
					if (::L1RCPB_FOR_L2BTB.at(this).invalidated) {

      					auto L1_evicted_entry = ::L1RCPB_FOR_L2BTB.at(this).evicted_data;
						uint64_t index = L1_evicted_entry.rand_tag & ((1 << L2RCPB_FOR_L2BTB_INDEX_WIDTH) - 1);
						uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache(L1_evicted_entry.rand_tag, REGION_OFFSET_L2,L2RCPB_FOR_L2BTB_INDEX_WIDTH)) << L2RCPB_FOR_L2BTB_INDEX_WIDTH) | index;
      					L1_evicted_entry.orig_tag = L1_evicted_entry.rand_tag;
						L1_evicted_entry.rand_tag =  comprsd_ip;
						//printf ("evicted %lu %lu \n", comprsd_ip, L1_evicted_entry.orig_tag);

						auto x = ::L2RCPB_FOR_L2BTB.at(this).check_hit(L1_evicted_entry);
						/*if (x.has_value()) {
							printf ("%lu %lu \n",L1_evicted_entry.orig_tag, x->orig_tag);
						}*/

      					assert (!(::L2RCPB_FOR_L2BTB.at(this).check_hit(L1_evicted_entry)));
      					::L2RCPB_FOR_L2BTB.at(this).fill(L1_evicted_entry);
      				}
				//}
				
            }

			if (!l2_rp_cache_has_opt_l2_btb_enc) {
				uint64_t cipher = this->get_cur_cipher(region_L2BTB,cur_k_L2, REGION_OFFSET_L2);
            	::L1RCPB_FOR_L2BTB.at(this).fill(::OTPCacheEntry{region_L2BTB, cipher});
				
      			if (::L1RCPB_FOR_L2BTB.at(this).invalidated) {

						auto L1_evicted_entry = ::L1RCPB_FOR_L2BTB.at(this).evicted_data;
						uint64_t index = L1_evicted_entry.rand_tag & ((1 << L2RCPB_FOR_L2BTB_INDEX_WIDTH) - 1);
						uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache(L1_evicted_entry.rand_tag, REGION_OFFSET_L2,L2RCPB_FOR_L2BTB_INDEX_WIDTH)) << L2RCPB_FOR_L2BTB_INDEX_WIDTH) | index;
						L1_evicted_entry.orig_tag =  L1_evicted_entry.rand_tag;
						L1_evicted_entry.rand_tag =  comprsd_ip;
						auto x = ::L2RCPB_FOR_L2BTB.at(this).check_hit(L1_evicted_entry);
						/*if (x.has_value()) {
							printf ("%lu %lu \n",L1_evicted_entry.orig_tag, x->orig_tag);
						}
						fflush(stdout);
						printf ("evicted %lu %lu \n", comprsd_ip, L1_evicted_entry.orig_tag);*/
						assert (!(::L2RCPB_FOR_L2BTB.at(this).check_hit(L1_evicted_entry)));
						::L2RCPB_FOR_L2BTB.at(this).fill(L1_evicted_entry);

      			}
			}
      #endif
      return false;
}

uint64_t O3_CPU::get_cmprsd_tag_otp_cache(uint64_t ipRandCache, uint64_t region_offset, uint64_t index_width) {

	uint64_t tag0_width = L1BTB_TAG2_START_POS -region_offset-index_width;
	uint64_t tag0 = ((ipRandCache >> index_width) & ((1 << tag0_width)-1));
	//uint64_t tag2 = (ipRandCache >> (tag0_width+index_width)) << 2;
	// Inst offset fix
	uint64_t tag2 = (ipRandCache >> (tag0_width+index_width)) << INST_SIZE_OFFSET;
	auto entry_tag2 = ::L1BTB_TAG2_BUF.at(this).check_hit({tag2, 0, ::branch_info::ALWAYS_TAKEN});
	::L1BTB_TAG2_BUF.at(this).fill(entry_tag2.value_or(::btb_entry_t{tag2}));
	uint64_t pos_tag2 = ::L1BTB_TAG2_BUF.at(this).return_pos(::btb_entry_t{tag2});
	//std::cout << " pos_tag2 " << pos_tag2 << std::endl;
	assert (pos_tag2 < L1BTB_TAG2_BUF_WAY); 
	uint64_t cmprsd_tag = tag0 | (pos_tag2 << tag0_width);
	return cmprsd_tag;

}

uint64_t O3_CPU::get_orig_tag_otp_cache(uint64_t cmprsd_tag, uint64_t region_offset, uint64_t index_width) {
	
	uint64_t tag0_width = L1BTB_TAG2_START_POS -region_offset-index_width;
	assert (tag0_width>0);
	uint64_t tag0 = (cmprsd_tag>>index_width) & ((1 << tag0_width)-1);

	uint64_t tag2_index = (cmprsd_tag >> (tag0_width+index_width));
	auto entry_tag2 = ::L1BTB_TAG2_BUF.at(this).get_entry(tag2_index);
	return (tag0 | (entry_tag2->tag() << tag0_width));

}

std::pair <uint64_t, bool> O3_CPU::get_cmprsd_tag(uint64_t orig_ip, uint64_t tag0_width, uint64_t tag0_start_pos) {

	//bool tag_cache_hit = true;
	//uint64_t tag0 = ((orig_ip >> L1BTB_TAG0_START_POS) & ((1 << L1BTB_TAG0_WIDTH)-1));

	//uint64_t tag0 = ((orig_ip >> L1BTB_TAG0_START_POS) & ((1 << tag0_width)-1));
	uint64_t tag0 = ((orig_ip >> tag0_start_pos) & ((1 << tag0_width)-1));
	// shifted left by 2 bits since the tag function in the btb_entry shift to the right by 2 bits
	//uint64_t tag1 = ((orig_ip >> L1BTB_TAG1_START_POS) & ((1 << L1BTB_TAG1_WIDTH)-1)) << 2;
	// inst offset fix
	uint64_t tag1 = ((orig_ip >> L1BTB_TAG1_START_POS) & ((1 << L1BTB_TAG1_WIDTH)-1)) << INST_SIZE_OFFSET;

	auto entry_tag1 = ::L1BTB_TAG1_BUF.at(this).check_hit({tag1, 0, ::branch_info::ALWAYS_TAKEN});

	::L1BTB_TAG1_BUF.at(this).fill(entry_tag1.value_or(::btb_entry_t{tag1}));
	uint64_t pos_tag1 = ::L1BTB_TAG1_BUF.at(this).return_pos(::btb_entry_t{tag1});
	//std::cout << " pos_tag1 " << pos_tag1 << std::endl;
	assert (pos_tag1 <  L1BTB_TAG1_BUF_WAY); 
	

	//uint64_t tag2 = (orig_ip >> L1BTB_TAG2_START_POS) << 2;
	// inst offset fix
	uint64_t tag2 = (orig_ip >> L1BTB_TAG2_START_POS) << INST_SIZE_OFFSET;

	auto entry_tag2 = ::L1BTB_TAG2_BUF.at(this).check_hit({tag2, 0, ::branch_info::ALWAYS_TAKEN});
	
	::L1BTB_TAG2_BUF.at(this).fill(entry_tag2.value_or(::btb_entry_t{tag2}));
	uint64_t pos_tag2 = ::L1BTB_TAG2_BUF.at(this).return_pos(::btb_entry_t{tag2});
	//std::cout << " pos_tag2 " << pos_tag2 << std::endl;
	assert (pos_tag2 < L1BTB_TAG2_BUF_WAY); 

	uint64_t cmprsd_tag = tag0 | (pos_tag1 << tag0_width) | (pos_tag2 << (L1BTB_TAG1_INDEX_WIDTH + tag0_width));
	//printf ("orig_ip %lu")
	//uint64_t BTB_ip = (full_tag << REGION_OFFSET) | enc_index;
	//btb_entry = ::L1BTB.at(this).check_hit({BTB_ip, 0, ::branch_info::ALWAYS_TAKEN});
	return {cmprsd_tag, (entry_tag1.has_value() && entry_tag2.has_value())};
}

uint64_t O3_CPU::get_orig_tag(uint64_t cmprsd_tag, uint64_t tag0_width) {
	
	//uint64_t tag0 = (cmprsd_tag & ((1 << L1BTB_TAG0_WIDTH)-1));

	//uint64_t tag1_index = ((cmprsd_tag >> L1BTB_TAG0_WIDTH)  & ((1 << L1BTB_TAG1_INDEX_WIDTH)-1));
	//auto entry_tag1 = ::L1BTB_TAG1_BUF.at(this).get_entry(tag1_index);
	//uint64_t tag2_index = ((cmprsd_tag >> (L1BTB_TAG0_WIDTH+L1BTB_TAG1_INDEX_WIDTH)));
	//std::cout << tag2_index << std::endl;
	//auto entry_tag2 = ::L1BTB_TAG2_BUF.at(this).get_entry(tag2_index);

	//return (tag0 | (entry_tag1->tag() << L1BTB_TAG0_WIDTH) | (entry_tag2->tag() << (L1BTB_TAG1_WIDTH + L1BTB_TAG0_WIDTH)));

	uint64_t tag0 = (cmprsd_tag & ((1 << tag0_width)-1));

	uint64_t tag1_index = ((cmprsd_tag >> tag0_width)  & ((1 << L1BTB_TAG1_INDEX_WIDTH)-1));
	auto entry_tag1 = ::L1BTB_TAG1_BUF.at(this).get_entry(tag1_index);
	uint64_t tag2_index = ((cmprsd_tag >> (tag0_width+L1BTB_TAG1_INDEX_WIDTH)));
	//std::cout << tag2_index << std::endl;
	auto entry_tag2 = ::L1BTB_TAG2_BUF.at(this).get_entry(tag2_index);

	return (tag0 | (entry_tag1->tag() << tag0_width) | (entry_tag2->tag() << (L1BTB_TAG1_WIDTH + tag0_width)));
}


std::tuple<uint64_t, uint8_t, uint8_t> O3_CPU::btb_prediction(uint64_t ip, bool is_branch, int &index_collision, int &tag_collision)
{
	bool L1_BTB_hit = false;
	bool prev_cipher_match = false;
	bool OTP_Cache_hit = true;
	uint8_t btbLoc = 0;
		
		uint64_t region_L1BTB = ip >> (REGION_OFFSET);
		auto RCP_entry_L1BTB = ::L1RCPB_FOR_L1BTB.at(this).check_hit({region_L1BTB,0, 0, 0});
		std::optional <btb_entry_t> btb_entry = {}; 

		// for L2
		uint64_t region_L2BTB = ip >> (REGION_OFFSET_L2);
		auto RCP_entry_L2BTB = ::L1RCPB_FOR_L2BTB.at(this).check_hit({region_L2BTB,0, 0, 0});
		
		if (RCP_entry_L1BTB.has_value()) {

				//uint64_t BTB_ip = (ip & ~((1 << REGION_OFFSET) - 1 ))
				// (RCP_entry_L1BTB->cipher ^ (ip & ((1 << REGION_OFFSET) - 1)));
				uint64_t enc_index = RCP_entry_L1BTB->cipher ^ (ip & ((1 << REGION_OFFSET) - 1));
				//printf (" in prediction orig_tag %lu compressed_tag %lu \n", ipRandCache, this->get_cmprsd_tag(ip));
				std::pair <uint64_t, bool> comprsd_tag = this->get_cmprsd_tag(ip, L1BTB_TAG0_WIDTH, L1BTB_TAG0_START_POS);
				
				if (comprsd_tag.second) {
					uint64_t BTB_ip = (comprsd_tag.first << REGION_OFFSET) | enc_index;
					btb_entry = ::L1BTB.at(this).check_hit({BTB_ip, 0, ::branch_info::ALWAYS_TAKEN});
				}
				//printf (" in prediction orig_tag %lu compressed_tag %lu has_value %d \n", ipRandCache, this->get_cmprsd_tag(ip), btb_entry.has_value());
				//printf ("BTB_prediction orig_pc %lu enc_pc %lu \n", ip, BTB_ip);
			if (btb_entry.has_value()) {
					//std::cout << " L1 BTB Hit " << std::endl;
					// We may be reading wrong target if the phases are different 
					if (btb_entry->phase == RCP_entry_L1BTB->phase) {
						L1_BTB_hit = true;
					} 
			}

			if (!L1_BTB_hit) {
				// checking hits with the previous RCP
				uint64_t enc_index = (RCP_entry_L1BTB->prev_cipher) ^ (ip & ((1 << REGION_OFFSET) - 1));

				std::pair <uint64_t, bool> comprsd_tag = this->get_cmprsd_tag(ip, L1BTB_TAG0_WIDTH, L1BTB_TAG0_START_POS);

				if (comprsd_tag.second) {
					uint64_t BTB_ip = (comprsd_tag.first << REGION_OFFSET) | enc_index;

					//BTB_ip = (ip & ~((1 << REGION_OFFSET) - 1 ))
					//							| (RCP_entry_L1BTB->prev_cipher ^ (ip & ((1 << REGION_OFFSET) - 1)));
					btb_entry = ::L1BTB.at(this).check_hit_without_lru_change({BTB_ip, 0, ::branch_info::ALWAYS_TAKEN});
				}

				if (btb_entry.has_value()) {
					bool cond = (RCP_entry_L1BTB->phase - btb_entry->phase == 1);
					if (cond) {
						#ifdef OPTIMIZATION2
							L1_BTB_hit = true;
								#ifdef OPTIMIZATION3
									prev_cipher_match = true;
								#endif
							::L1BTB.at(this).invalidate_modif(*btb_entry);
						#endif
					}
				}
			}
		} 
	// uint64_t L2_ip = (ip & ~((1 << REGION_OFFSET_L2) - 1 ))
	//			| (RCP_entry_L2BTB->cipher ^ (ip & ((1 << REGION_OFFSET_L2) - 1)));
	#ifdef MSB_TAG_BUF_FOR_L2
		uint64_t L2_enc_index = RCP_entry_L2BTB->cipher ^ (ip & ((1 << REGION_OFFSET_L2) - 1));
		std::pair <uint64_t, bool> _comprsd_tag = this->get_cmprsd_tag(ip, L2BTB_TAG0_WIDTH, L2BTB_TAG0_START_POS);
		uint64_t L2_ip;
		if (_comprsd_tag.second) {
			L2_ip = (_comprsd_tag.first << REGION_OFFSET_L2) | L2_enc_index;
		} else if (!L1_BTB_hit) {
			return {0, false, btbLoc};
		}
	#else
		uint64_t L2_ip = (ip & ~((1 << REGION_OFFSET_L2) - 1 ))
				| (RCP_entry_L2BTB->cipher ^ (ip & ((1 << REGION_OFFSET_L2) - 1)));
	#endif
	// use BTB for all other branches + direct calls
	

	// no prediction for this IP
	// In case of the OTP cache miss, it could be a 
	// L1_BTB_hit 
	// for the baseline (without encryption), it will always be a OTP cache miss
	// For the baseline, OTP_Cache_hit is set to true so the second condition 
	// will always be false
	if (!L1_BTB_hit || (L1_BTB_hit && !OTP_Cache_hit)) {
	        // check the L2 BTB
		#ifdef USEOTPCACHE
		//if (!(L1_BTB_hit && !OTP_Cache_hit))  btb_entry
		if (!L1_BTB_hit) { 
			btb_entry = ::L2BTB.at(this).check_hit({L2_ip, 0, ::branch_info::ALWAYS_TAKEN});
		}
		#else
			btb_entry = ::L2BTB.at(this).check_hit({L2_ip, 0, ::branch_info::ALWAYS_TAKEN});
		#endif
		if (!btb_entry.has_value()) {
			return {0, false, btbLoc};
		} else  
			btbLoc = 2;
	} else {
		btbLoc = 1;
		#ifdef OPTIMIZATION3
			if (prev_cipher_match) 
				btbLoc = 3;
		#endif
	}
		
	#ifdef USEOTPCACHE
		assert(btbLoc > 0);
	#endif
	if (btb_entry->orig_ip_tag != ip) {
		uint64_t mask;
		if (btbLoc ==1 || btbLoc == 3) {
			mask = (1 << REGION_OFFSET) - 1;
		} else if (btbLoc == 2) {
			mask = (1 << REGION_OFFSET_L2) - 1;
		} else 
			assert (false);

		if ((ip & mask) == (btb_entry->orig_ip_tag & mask)) {
			index_collision = 1;
			// Do not expect this condition to be true
			assert (false);
		} else {
			tag_collision = 1;
		}

              // invalidate if it does not match. 
              // If the ip is a non-branch instruction entry would be invalidated
              // If the ip is a branch instruction current entry would be invalidated
              // and the new entry would be inserted at the time of BTB update which 
              // happens speculatively. see do_predict_branch function in the ooo_cpu.cc
              // DO NOT INVALIDATE SHADOW HITS HERE (btbLoc == 3)
	      //
		if (btbLoc == 1) 
			::L1BTB.at(this).invalidate_modif(*btb_entry);
		else if (btbLoc == 2) 
			::L2BTB.at(this).invalidate_modif(*btb_entry);
		
	}

	if (btb_entry->type == ::branch_info::RETURN) {
		if (std::empty(::RAS[this])) {
			//printf ("missing return in the RAS \n");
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

   //uint64_t L2_ip = ip;
   uint64_t orig_ip = ip;
   uint64_t region_L2BTB = ip >> (REGION_OFFSET_L2);
   auto RCP_entry_L2BTB = ::L1RCPB_FOR_L2BTB.at(this).check_hit({region_L2BTB,0, 0, 0});
   assert (RCP_entry_L2BTB.has_value());
   //uint64_t L2_ip = (ip & ~((1 << REGION_OFFSET_L2) - 1 ))
   //				| (RCP_entry_L2BTB->cipher ^ (ip & ((1 << REGION_OFFSET_L2) - 1)));
   #ifdef MSB_TAG_BUF_FOR_L2
            uint64_t L2_enc_index = RCP_entry_L2BTB->cipher ^ (ip & ((1 << REGION_OFFSET_L2) - 1));
            std::pair <uint64_t, bool> _comprsd_tag = this->get_cmprsd_tag(ip, L2BTB_TAG0_WIDTH, L2BTB_TAG0_START_POS);
            assert (_comprsd_tag.second); 
            uint64_t L2_ip = (_comprsd_tag.first << REGION_OFFSET_L2) | L2_enc_index;
    #else
            uint64_t L2_ip = (ip & ~((1 << REGION_OFFSET_L2) - 1 ))
                            | (RCP_entry_L2BTB->cipher ^ (ip & ((1 << REGION_OFFSET_L2) - 1)));
    #endif


   uint64_t region_L1BTB = ip >> (REGION_OFFSET);
   auto RCP_entry_L1BTB = ::L1RCPB_FOR_L1BTB.at(this).check_hit({region_L1BTB, 0, 0});

        total_accesses++;
	#ifdef ENABLE_L2_BTB_FLUSH
        	total_l1_access++;
		if (total_l1_access == TOTAL_L1_ACCESS_NEEDED_L2) {
			::L2BTB.at(this).invalidate_all();
			total_l1_access = 0;
			std::cout << " invalidating L2 " << std::endl;
		}
	 #endif
		/*uint64_t cur_cipher = 0;
		if (RCP_entry_L1BTB.has_value()) {
			cur_cipher = RCP_entry_L1BTB->cipher;
		} */
		// should always has the value
		assert (RCP_entry_L1BTB.has_value());
		std::pair <uint64_t,uint64_t> ciphers;
		if (total_accesses==TOTAL_ACCESS) {
				  #ifdef ENABLE_BTB_FLUSH
       		          total_reencryption++;
					  if (total_reencryption==BTB_FLUSH_PERIOD) {
					  		::L1BTB.at(this).invalidate_all();
					  		total_reencryption = 0;
					  }
  				  #endif
                  total_accesses=0;
				  prev_k = cur_k;
				  cur_k = dis(gen);
				  cur_phase++;
         } 
		 if (RCP_entry_L1BTB.has_value()) { 
					std::pair <uint64_t,uint64_t> ciphers = this->get_ciphers(region_L1BTB, cur_k, prev_k); 
					RCP_entry_L1BTB->cipher = ciphers.first;
					RCP_entry_L1BTB->prev_cipher = ciphers.second;
					RCP_entry_L1BTB->phase = cur_phase;
		 }

		 ciphers = this->get_ciphers(region_L1BTB, cur_k, prev_k); 
		 
		 //uint64_t BTB_ip = (ip & ~((1 << REGION_OFFSET) - 1 ))
         // | (ciphers.first ^ (ip & ((1 << REGION_OFFSET) - 1)));
		
		//DA
		uint64_t enc_index = ciphers.first ^ (ip & ((1 << REGION_OFFSET) - 1));
		
		std::pair <uint64_t, bool> comprsd_tag = this->get_cmprsd_tag(ip, L1BTB_TAG0_WIDTH, L1BTB_TAG0_START_POS);
		uint64_t BTB_ip = (comprsd_tag.first << REGION_OFFSET) | enc_index;
		
		// DA:: get the modified tag here 
		//printf ("BTB_update orig_pc %lu enc_pc %lu \n", ip, BTB_ip);
		ip = BTB_ip;
		if (cur_phase == 0) {
			assert(ciphers.first==ciphers.second);
		}
		//std::cout << " phase " << cur_phase << " " << region_L1BTB << " " << ciphers.first << " " << ciphers.second << std::endl;
		::L1RCPB_FOR_L1BTB.at(this).fill(RCP_entry_L1BTB.value_or(::OTPCacheEntry{region_L1BTB, ciphers.first,ciphers.second,cur_phase}));


  auto btb_entry = ::L1BTB.at(this).check_hit({ip, branch_target, type});
  if (btb_entry.has_value()) {
    btb_entry->type = type;
    if (branch_target != 0) {
      btb_entry->target = branch_target;
	} 
	btb_entry->phase = cur_phase;
	//assert (region_L1BTB_entry->phase==cur_phase);
  }

  if (branch_target != 0) {
	auto btb_entry_L2 = ::L2BTB.at(this).check_hit({L2_ip, branch_target, type});
	// If the btb_entry has value already which indicates it is a L1 hit
	//::L1BTB.at(this).fill(btb_entry.value_or(::btb_entry_t{ip, branch_target, type,cur_phase, region_L1BTB}));
	::L1BTB.at(this).fill(::btb_entry_t{ip, branch_target, type, cur_phase, region_L1BTB, orig_ip});

	// assuming an inclusive L2 BTB for now
	// find the one evicted from L1
	// first we invalidate the L2 entry for this pc
	if (btb_entry_L2.has_value()) {
		::L2BTB.at(this).invalidate_modif(*btb_entry_L2);
	}
	// find the one evicted from L1 and it back to L2
	// Do not do back invalidation
	if (::L1BTB.at(this).invalidated == true) {
		auto btb_entry = ::L1BTB.at(this).evicted_data;
	
			// find the cipher for the evicted data
			
			// we lose the last two bits
			// But, it should not hurt the performance
			uint64_t comprsd_tag_L1BTB_evicted_entry =  (btb_entry.ip_tag >> REGION_OFFSET);

			uint64_t orig_tag = this->get_orig_tag((btb_entry.ip_tag >> REGION_OFFSET),L1BTB_TAG0_WIDTH);
			//printf ("orig_tag %lu full_tag %lu cmprsd_tag %lu \n", orig_tag, btb_entry.full_tag, (btb_entry.ip_tag >> REGION_OFFSET));
			assert(orig_tag==btb_entry.full_tag);
			uint64_t _region_L1BTB = orig_tag;

			// get the full tag for L2BTB
			btb_entry.ip_tag = (orig_tag << REGION_OFFSET) | (btb_entry.ip_tag & ((1 << REGION_OFFSET) - 1));
			
			auto RCP_entry = ::L1RCPB_FOR_L1BTB.at(this).check_hit_without_lru_change({_region_L1BTB, 0, 0, 0});
			#ifdef HIER_RANDOMCACHESIZE
				uint64_t index = _region_L1BTB & ((1 << L2RCPB_FOR_L1BTB_INDEX_WIDTH) - 1);

				// L2RCPB has compressed tags
			    uint64_t comprsd_ip = ((this->get_cmprsd_tag_otp_cache(_region_L1BTB, REGION_OFFSET,L2RCPB_FOR_L1BTB_INDEX_WIDTH)) << L2RCPB_FOR_L1BTB_INDEX_WIDTH) | index;

				auto RCP_entry_L1 = ::L1RCPB_FOR_L1BTB.at(this).check_hit_without_lru_change({_region_L1BTB, 0, 0, 0});
				auto RCP_entry_L2 = ::L2RCPB_FOR_L1BTB.at(this).check_hit_without_lru_change({comprsd_ip,0, 0, 0});

				if (RCP_entry_L1.has_value() || RCP_entry_L2.has_value()) {
					RCP_entry = RCP_entry_L2.has_value()? RCP_entry_L2 : RCP_entry_L1;
				} else {
					RCP_entry = {};
				}
			#endif
			bool can_evict = false;
			if (!RCP_entry.has_value()) {
					std::pair <uint64_t, uint64_t> ciphers = this->get_ciphers(_region_L1BTB, cur_k, prev_k);
					if (btb_entry.phase == cur_phase) {
						uint64_t evicted_BTB_ip = (btb_entry.ip_tag & ~((1 << REGION_OFFSET) - 1 ))
									| (ciphers.first ^ (btb_entry.ip_tag & ((1 << REGION_OFFSET) - 1)));
						btb_entry.ip_tag = evicted_BTB_ip;
						can_evict = true;
						//::L2BTB.at(this).fill(btb_entry);
					} else if (btb_entry.phase == cur_phase-1) {
						uint64_t evicted_BTB_ip = (btb_entry.ip_tag & ~((1 << REGION_OFFSET) - 1 ))
									| (ciphers.second ^ (btb_entry.ip_tag & ((1 << REGION_OFFSET) - 1)));
						btb_entry.ip_tag = evicted_BTB_ip;
						can_evict = true;
						//::L2BTB.at(this).fill(btb_entry);
					}
			}

			// if the otp cache stores a valid entry
			if (RCP_entry.has_value()) {
				// only insert into the L2 Cache if the 
				// phase matches
				#ifdef DEBUG 
						printf (" Phase difference on eviction %d \n", RCP_entry->phase - btb_entry.phase);
				#endif
			
				if (btb_entry.phase == RCP_entry->phase) {
					uint64_t evicted_BTB_ip = (btb_entry.ip_tag & ~((1 << REGION_OFFSET) - 1 ))
								| (RCP_entry->cipher ^ (btb_entry.ip_tag & ((1 << REGION_OFFSET) - 1)));
					
					btb_entry.ip_tag = evicted_BTB_ip;
					can_evict = true;
					//::L2BTB.at(this).fill(btb_entry);
				} else {
						
					// If phase of the evicted L1 entry differs by 1, we use 
					// prev_cipher to compute the original tag
					bool cond = (RCP_entry->phase - btb_entry.phase == 1);
					if (cond) {
					
						#ifdef OPTIMIZATION1
								uint64_t evicted_BTB_ip = (btb_entry.ip_tag & ~((1 << REGION_OFFSET) - 1 ))
											| (RCP_entry->prev_cipher ^ (btb_entry.ip_tag & ((1 << REGION_OFFSET) - 1)));
								btb_entry.ip_tag = evicted_BTB_ip;
								can_evict = true;
								// resetting the BTB since the phase has changed
								//btb_entry.eviction_counter=0;
								//::L2BTB.at(this).fill(btb_entry);
								//std::cout << " L2 BTB fill " << std::endl;
						#endif
					}
				} 
			}    
			if (can_evict == true) {
					uint64_t region_L2_evict = btb_entry.ip_tag >> (REGION_OFFSET_L2);
					uint64_t cipher = this->get_cur_cipher(region_L2_evict , cur_k_L2, REGION_OFFSET_L2);
					
					#ifdef MSB_TAG_BUF_FOR_L2
						std::pair <uint64_t, bool> _cmprsd_tag =  this->get_cmprsd_tag(btb_entry.ip_tag, L2BTB_TAG0_WIDTH, L2BTB_TAG0_START_POS);
						btb_entry.ip_tag = ( _cmprsd_tag.first << REGION_OFFSET_L2)
											| (cipher ^ (btb_entry.ip_tag & ((1 << REGION_OFFSET_L2) - 1)));

						assert ((cipher >> REGION_OFFSET_L2) == 0);
						//assertion should be true
						//std::cout << comprsd_tag_L1BTB_evicted_entry << std::endl;
						//std::cout << (btb_entry.ip_tag >> REGION_OFFSET_L2) << std::endl;

						assert ((comprsd_tag_L1BTB_evicted_entry >> (L1BTB_TAG0_WIDTH-L2BTB_TAG0_WIDTH)) == (btb_entry.ip_tag >> REGION_OFFSET_L2));
					#else
						btb_entry.ip_tag = (btb_entry.ip_tag & ~((1 << REGION_OFFSET_L2) - 1 ))
							| (cipher ^ (btb_entry.ip_tag & ((1 << REGION_OFFSET_L2) - 1)));
					#endif
					::L2BTB.at(this).fill(btb_entry);
			}

	}
  }
}
