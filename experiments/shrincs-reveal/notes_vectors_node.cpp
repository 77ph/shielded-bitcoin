// Runs the SHRINCS vectors of crypto-notes 000011 (verify.csv) through the node's own verifier, crypto/shrincs.cpp.
#include <crypto/shrincs.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
static std::vector<unsigned char> hex(const std::string& s){std::vector<unsigned char> v; for(size_t i=0;i+1<s.size();i+=2) v.push_back((unsigned char)std::stoul(s.substr(i,2),nullptr,16)); return v;}
static std::vector<std::string> split(const std::string& line){std::vector<std::string> f; std::string cur; bool q=false; for(char c: line){ if(c=='"'){q=!q;} else if(c==','&&!q){f.push_back(cur);cur.clear();} else cur+=c;} f.push_back(cur); return f;}
int main(int argc,char**argv){std::ifstream in(argv[1]); std::string line; std::getline(in,line); int n=0,valid=0,bad=0; while(std::getline(in,line)){ auto f=split(line); if(f.size()<6) continue; n++; bool exp=f[4]=="TRUE"; valid+=exp; auto pk=hex(f[0]),msg=hex(f[1]),ctx=hex(f[2]),sig=hex(f[3]); bool got=shrincs::Verify(msg,sig,ctx,pk); if(got!=exp){bad++; std::cout<<"  disagree: "<<f[5]<<" expected "<<f[4]<<" got "<<got<<"\n";}} std::cout<<"node rows "<<n<<" valid "<<valid<<" disagreements "<<bad<<"\n";}
