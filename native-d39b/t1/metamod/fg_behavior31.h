#pragma once
#include <cmath>
#include <cstdint>

// Session-local observations. Never used by authorization, damage or input paths.
struct FG_Window31 {
    struct Entry { long long at; bool match; };
    Entry entries[16]{};
    unsigned next=0;
    void add(long long at,bool match) noexcept {
        entries[next]={at,match};
        next=(next+1)%16;
    }
    struct Summary { unsigned n=0,yes=0; const char *state="INSUFFICIENT"; };
    Summary read(long long now,unsigned minimum,unsigned percent,bool available=true) const noexcept {
        Summary r;
        if(!available || now<0){r.state="UNAVAILABLE";return r;}
        for(const auto &e:entries)if(e.at>0 && now>=e.at && now-e.at<60000){
            ++r.n;r.yes+=e.match;
        }
        if(r.n>=minimum)r.state=r.yes*100>=r.n*percent?"REVIEW":"OBSERVED";
        return r;
    }
};

#include "pattern36.h"
#include "evidence39.h"
struct FG_Behavior31 {
    FG_Pattern36 d36;
    FG_Evidence39 d39;
    bool humanHit=false;
    FG_Pattern36::Window taps,recoil,landing,strafe,duck,groundDuck;
    struct Input {
        unsigned ms=0,buttons=0;
        double side=0,preP=0,preY=0;
        bool ground=false,valid=false;
    } in;
    struct Ray {double x=0,y=0,z=0;bool valid=false;} ray;
    long long last=-1,edge=-1,air=-1,lastTurn=-1,clockStart=-1,lastBlock=-1;
    double pitch=0,yaw=0,kickP=0,kickY=0;
    unsigned buttons=0,budget=0,fast=0,frames=0;
    int side=0;
    bool ground=false,linked=false,kicked=false,held=false;
    long long crouch=-1;
    unsigned crouchCommands=0;
    std::uint64_t batched=0,shortGrouped=0,landings=0,turns=0;
    std::uint64_t blocks=0,rays=0,closeRays=0;
    double ratio=0;
    void interrupt() noexcept {
        d36.interrupt();d39={};humanHit=false;
        last=edge=air=lastTurn=clockStart=lastBlock=-1;
        side=0;fast=frames=budget=0;linked=kicked=false;
        crouch=-1;
        in={};ray={};
    }
    void begin(unsigned ms,unsigned keys,double move,double pp,double py,bool floor,bool ok) noexcept {
        humanHit=false;in={ms,keys,move,pp,py,floor,ok};ray={};
    }
    void direction(double x,double y,double z) noexcept {
        if(!in.valid || ray.valid)return;
        const double n=x*x+y*y+z*z;
        if(n>.99 && n<1.01)ray={x,y,z,true};
    }
    // TraceAttack is sampled on hits only. This residual cannot estimate weapon spread.
    void residual(double p,double y) noexcept {
        constexpr double rad=0.017453292519943295;
        const double a=(p+in.preP)*rad,b=(y+in.preY)*rad;
        const double dx=ray.x-std::cos(a)*std::cos(b),dy=ray.y-std::cos(a)*std::sin(b);
        const double dz=ray.z+std::sin(a);
        ++rays;
        if(dx*dx+dy*dy+dz*dz<0.00000305)++closeRays;
    }
    const char *timing(long long now) const noexcept {
        if(now<0)return "UNAVAILABLE";
        if(lastBlock<0 || now<lastBlock || now-lastBlock>5500)return "INSUFFICIENT";
        return fast>=3?"REVIEW":"OBSERVED";
    }
    void finish(long long now,double p,double y,bool trace,double postP,double postY,bool ok) noexcept {
        if(now<last)*this=FG_Behavior31{};
        if(!ok || !in.valid || now<0 || !in.ms || in.ms>100 ||
           !std::isfinite(p)||!std::isfinite(y)||std::abs(p)>80||
           !std::isfinite(in.side)||!std::isfinite(in.preP)||!std::isfinite(in.preY)||
           !std::isfinite(postP)||!std::isfinite(postY)){interrupt();return;}
        if(last>=0 && now-last>150){interrupt();return;}
        d39.observe({now,p,y,postP-in.preP,postY-in.preY,in.buttons,in.ground,trace && humanHit});
        d36.observe({now,p,y,postP-in.preP,postY-in.preY,in.buttons,in.ground,trace && humanHit});
        in.valid=false;
        // Budget every command, but advance the frame count once per timestamp.
        if(clockStart<0)clockStart=now;
        if(now-clockStart>=5000){
            ratio=double(budget)/double(now-clockStart);
            if(frames>=100){
                ++blocks;lastBlock=now;
                fast=ratio>1.15?(fast<3?fast+1:3):0;
            }else{fast=0;lastBlock=-1;}
            budget=frames=0;clockStart=now;
        }
        if(budget>60000){interrupt();return;}
        budget+=in.ms;
        if(now==last)++batched;else ++frames;
        const bool attack=(in.buttons&1)!=0;
        const bool continuous=last>=0 && now-last<=50;
        if(!continuous){edge=air=lastTurn=crouch=-1;side=0;kicked=linked=false;}
        if(continuous){
            const double dy=std::remainder(y-yaw,360.);
            if(attack && !(buttons&1)){edge=now;linked=trace;held=false;}
            else if(attack)held=true;
            if(!attack && edge>=0){
                // A held button spanning multiple commands may have only one timestamp.
                if(!held && now==edge)++shortGrouped;
                else taps.add(now,linked && !held && now-edge<=25);
                edge=-1;
            }
            if(kicked && attack && (buttons&1)){
                const double dp=p-pitch+kickP,err=dy+kickY;
                recoil.add(now,dp*dp+err*err<0.0025);
            }
            if(!in.ground && ground)air=now;
            if(in.ground && !ground){
                if(air>=0 && now-air>=120){
                    ++landings;
                    landing.add(now,(in.buttons&2) && !(buttons&2));
                    duck.add(now,(in.buttons&4) && !(buttons&4));
                }
                air=lastTurn=-1;side=0;
            }
            // Count completed ground-only crouches independently of landing edges.
            if(!ground || !in.ground)crouch=-1;
            else if(in.buttons&4){
                if(!(buttons&4)){crouch=now;crouchCommands=1;}
                else if(crouch>=0 && crouchCommands<4)++crouchCommands;
            }else if(crouch>=0){
                if(now>crouch)groundDuck.add(now,crouchCommands<=2 && now-crouch<=40);
                crouch=-1;
            }
            if(!in.ground && !ground && air>=0 && std::abs(in.side)>20){
                const int sign=in.side>0?1:-1;
                if(side && sign!=side && (lastTurn<0 || now-lastTurn>=40)){
                    ++turns;
                    strafe.add(now,dy*sign<-.25 && std::abs(dy)<30);
                    lastTurn=now;
                }
                side=sign;
            }
        }
        if(attack && trace && ray.valid)residual(p,y);
        kickP=postP-in.preP;kickY=postY-in.preY;
        const double magnitude=kickP*kickP+kickY*kickY;
        kicked=attack && magnitude>=.25 && magnitude<=100.;
        last=now;buttons=in.buttons;pitch=p;yaw=y;ground=in.ground;
    }
};
