/*
 *    Copyright 2023 The ChampSim Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef MSL_RAND_TABLE_H
#define MSL_RAND_TABLE_H

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>
#include <random>
#include <cstdint>

#include "msl/bits.h"
#include <iostream>

namespace champsim::msl
{
namespace detail
{
//template <typename T>
//struct table_indexer {
//  auto operator()(const T& t) const { return t.index(); }
//};
//
template <typename T>
struct table_tagger_btb {
  auto operator()(const T& t, int level, int num_btb_sets) const { 
    int btb_index_width = lg2(num_btb_sets);
    if (level==2) {
        uint64_t X1 = (t.tag() >> btb_index_width) & 0xFFFF;
        uint64_t X2 = (t.tag() >> (btb_index_width+16)) & 0xFFFF;
        //std::cout << " L1BTB tag " << (X1 ^ X2) << std::endl;
        return (X1 ^ X2);
    } else if (level==1) {

        //uint64_t X1 = (t.tag() >> btb_index_width) & 0xFFFF;
        //uint64_t X2 = (t.tag() >> (btb_index_width+16)) & 0xFFFF;
        uint64_t X1 = (t.tag() >> 10) & 0xFFFF;
        uint64_t X2 = (t.tag() >> (10+16)) & 0xFFFF;
	uint64_t lower_pc_bit_width = 10-btb_index_width;
	uint64_t tag = (t.tag() >> btb_index_width) & ((1<< lower_pc_bit_width)-1);
	tag = tag | ((X1 ^ X2) << lower_pc_bit_width);
        //std::cout << " ip " << t.tag() << " L1BTB tag " <<  tag << std::endl;
        return tag;
	//return t.tag();
    }
    return t.tag();
  }
};
} // namespace detail
std::random_device rd;

template <typename T, typename SetProj = detail::table_indexer<T>, typename TagProj = detail::table_tagger_btb<T>>
class rand_table
{
public:
  using value_type = T;
  bool invalidated;
  value_type evicted_data;

private:
  struct block_t {
    uint64_t last_used = 0;
    value_type data;
  };
  using block_vec_type = std::vector<block_t>;

  SetProj set_projection;
  TagProj tag_projection;
  
  //std::random_device rd;  // Seed
  std::default_random_engine eng;  // Random number engine
  std::uniform_int_distribution<int> distr;

  std::size_t NUM_SET, NUM_WAY;
  std::size_t LEVEL;
  uint64_t access_count = 0;
  block_vec_type block{NUM_SET * NUM_WAY};

  auto get_set_span(const value_type& elem)
  {
    using diff_type = typename block_vec_type::difference_type;
    auto set_idx = static_cast<diff_type>(set_projection(elem) & bitmask(lg2(NUM_SET)));
    auto set_begin = std::next(std::begin(block), set_idx * static_cast<diff_type>(NUM_WAY));
    auto set_end = std::next(set_begin, static_cast<diff_type>(NUM_WAY));
    return std::pair{set_begin, set_end};
  }

  auto match_func(const value_type& elem)
  {
    return [tag = tag_projection(elem,this->LEVEL,this->NUM_SET), proj = this->tag_projection, l = this->LEVEL, s = this->NUM_SET](const block_t& x) {
      return x.last_used > 0 && proj(x.data,l,s) == tag;
    };
  }

// x and y must be cache entries 

  template <typename U>
  auto match_and_check(U tag)
  {
    return [tag, proj = this->tag_projection, l = this->LEVEL, s = this->NUM_SET](const auto& x, const auto& y) {
      auto x_valid = x.last_used > 0;
      auto y_valid = y.last_used > 0;
      auto x_match = proj(x.data,l,s) == tag;
      auto y_match = proj(y.data,l,s) == tag;
      auto cmp_lru = x.last_used < y.last_used;
      return !x_valid || (y_valid && ((!x_match && y_match) || ((x_match == y_match) && cmp_lru)));
    };
  }

public:
  std::optional<value_type> check_hit(const value_type& elem)
  {
    auto [set_begin, set_end] = get_set_span(elem);
    auto hit = std::find_if(set_begin, set_end, match_func(elem));

    if (hit == set_end)
      return std::nullopt;
    
    //std::cout << " hit ip " << hit->data.ip_tag  << std::endl;
    hit->last_used = ++access_count;
    return hit->data;
  }

  uint64_t return_pos(const value_type& elem)
  {
    auto [set_begin, set_end] = get_set_span(elem);
    auto hit = std::find_if(set_begin, set_end, match_func(elem));

    assert(hit != set_end);

    return (set_begin-hit);
  }


  std::optional<value_type> get_entry(int pos)
  {
    assert (pos < NUM_WAY);
    return block[pos];
  }
  
  std::optional<value_type> check_hit_without_lru_change(const value_type& elem)
  {
    auto [set_begin, set_end] = get_set_span(elem);
    auto hit = std::find_if(set_begin, set_end, match_func(elem));

    if (hit == set_end)
      return std::nullopt;

    //hit->last_used = ++access_count;
    return hit->data;
  }

  int return_lru_pos(const value_type& elem) {
	auto [set_begin, set_end] = get_set_span(elem);
  	auto hit = std::find_if(set_begin, set_end, match_func(elem));
	if (hit == set_end)
		return -1;
	//assert (hit !=set_end);
	uint64_t last_used = hit->last_used;
	int lru_pos = 0;
	for (auto it = set_begin; it < set_end; it++) {
		if (it->last_used > last_used) {
			lru_pos++;
		}
	}
	return lru_pos;
  }
  //void invalidate(const value_type& elem)
  //{
  //  auto [set_begin, set_end] = get_set_span(elem);
  //  auto hit = std::find_if(set_begin, set_end, match_func(elem));
  //  // invalidating   
  //  if (hit != set_end)
  //    hit->last_used = 0;
  //}

  //std::optional<value_type> fill(const value_type& elem)
  void fill(const value_type& elem)
  {
    auto tag = tag_projection(elem,LEVEL,NUM_SET);
    auto [set_begin, set_end] = get_set_span(elem);
    //printf ("#ways %d \n", NUM_WAY);
    
    /*int val = distr(eng);
    std::cout <<  val << std::endl;
    auto hit = this->check_hit(const value_type& elem);
    if (!hit->has_value()) {
        // replace one of them 
        int val = distr(eng);
        *(set_begin+val) = {++access_count, elem};
    }*/
    //value_type evicted_data; 
    if (set_begin != set_end) {
      auto [miss, hit] = std::minmax_element(set_begin, set_end, match_and_check(tag));

      if (tag_projection(hit->data,LEVEL,NUM_SET) == tag) {
        *hit = {++access_count, elem};
      	invalidated = false;
        //std::cout << " hit " << std::endl; 
      } else {
	    if (miss->last_used > 0) { 
            int val = distr(eng);
	    assert (val < NUM_WAY); 
      	    //std::cout << " evicting " << val << std::endl;
	    evicted_data = (set_begin+val)->data;
            *(set_begin+val) = {++access_count, elem};
            invalidated = true;
            //return evicted_data;
          } else {
	            // this condition will be executed if there is an 
              // exisiting invalid entry
              *miss = {++access_count, elem};
              invalidated = false;
          }
            //std::cout << " miss " << invalidated << std::endl;
      }
    }
    //return {};
  }

 /* void early_invalidate(uint64_t region, int offset, uint64_t phase) {
  	for (auto it = block.begin(); it < block.end(); it++) {
		if (((tag_projection(it->data) >> (offset-2)) == region) && (it->data.phase!= phase)) {
			it->last_used=1;
		}
	}
  }*/
  void invalidate_all() {
    std::for_each(block.begin(), block.end(), [](auto& cur_block) {
        cur_block.last_used = 0;
    });
  }
  std::optional<value_type> invalidate(const value_type& elem)
  {
    auto [set_begin, set_end] = get_set_span(elem);
    auto hit = std::find_if(set_begin, set_end, match_func(elem));
    hit->last_used = 0;
    if (hit == set_end)
      return std::nullopt;

    return std::exchange(*hit, {}).data;
  }
  std::vector <std::optional<value_type>> early_evict_cand(const value_type& elem) {
        std::vector <std::optional<value_type>> vec;
	auto [set_begin, set_end] = get_set_span(elem);
	for (auto it = set_begin; it != set_end; it++) { 
        	if (it->last_used > 0)
			vec.push_back(it->data);
	}
   	return vec; 
  }

    void invalidate_modif(const value_type& elem)
  {
    auto [set_begin, set_end] = get_set_span(elem);
    auto hit = std::find_if(set_begin, set_end, match_func(elem));

    if (hit == set_end)
      return;

    hit->last_used = 0;
    return;
  }

  // eng(rd()), distr(0, ways - 1)
  /*
  rand_table(std::size_t sets, std::size_t ways, std::size_t level, SetProj set_proj, TagProj tag_proj)
      : set_projection(set_proj), tag_projection(tag_proj), NUM_SET(sets), NUM_WAY(ways), LEVEL(level), eng(rd()), distr(0, ways - 1) 
  {
    std::cout << " I am here " << level << std::endl;
    assert(sets == 0 || sets == (1ull << lg2(sets)));
  }
*/

  rand_table(std::size_t sets, std::size_t ways, std::size_t level, SetProj set_proj, TagProj tag_proj)
      : set_projection(set_proj), tag_projection(tag_proj), NUM_SET(sets), NUM_WAY(ways), LEVEL(level), eng(257347117), distr(0, ways - 1) 
  {
    std::cout << " I am here " << level << std::endl;
    assert(sets == 0 || sets == (1ull << lg2(sets)));
  }


  rand_table(std::size_t sets, std::size_t ways, std::size_t level, SetProj set_proj) : rand_table(sets, ways, level, set_proj, {}) {}
  rand_table(std::size_t sets, std::size_t ways, std::size_t level) : rand_table(sets, ways, level, {}, {}) {}
};
} // namespace champsim::msl

#endif
