/******************************************************************************

                              Online C++ Compiler.
               Code, Compile, Run and Debug C++ program online.
Write your code in this editor and press "Run" button to compile and execute it.

*******************************************************************************/

#include <iostream>
#include <vector>
#include<algorithm>

struct example {
    bool valid;
};

int main()
{
    std::cout<<"Hello World";

    std::vector<example> my_vec{10};
    for (auto it = my_vec.begin(); it != my_vec.end(); it++) {
        it->valid=0;
    }
    
    
    
    std::for_each(my_vec.begin(), my_vec.end(), [] (auto & my_example) {
        my_example.valid = true;
    });
    
    for (auto it = my_vec.begin(); it != my_vec.end(); it++) {
        std::cout << it->valid << std::endl;
    }
    return 0;
}

