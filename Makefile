export CC=g++
# Whole-program ASAN (all static libs must use the same flags). Disable with: make SANITIZER_FLAGS=
SANITIZER_FLAGS ?= -fsanitize=address,undefined
export SANITIZER_FLAGS

export DPDK_CFLAGS := $(shell pkg-config --cflags libdpdk)
export DPDK_LIBS   := $(shell pkg-config --libs libdpdk)

ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
    DPDK_CFLAGS += -mssse3
endif

ifeq ($(ARCH),aarch64)
    DPDK_CFLAGS += -march=armv8-a+simd
endif

export CFLAGS=-g -Wcast-align -fpermissive ${DPDK_CFLAGS} -Wall -Wextra -Wmissing-prototypes -Wold-style-definition -Wold-style-declaration -gdwarf-2 -g3 -Wignored-qualifiers -g ${SANITIZER_FLAGS} -MMD -MP
BUILD_TIMER := .build_timer

# GoBGP gRPC: set to 1 to link libgrpc_wrapper.a (default), 0 to use weak stubs.
GOBGP_GRPC ?= 1
# Private protobuf 27.3 / gRPC 1.66.2 install; ignored if absent (falls back to system pkg-config path).
GRPC_PREFIX ?= $(HOME)/sdk/grpc-1.66.2
ifeq ($(GOBGP_GRPC),1)
ifneq ($(wildcard $(GRPC_PREFIX)/lib/pkgconfig/grpc++.pc),)
export PKG_CONFIG_PATH := $(GRPC_PREFIX)/lib/pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))
endif
endif
GOBGP_GRPC_CPPFLAGS = -std=c++17 -ILayer5/gobgp -ILayer5/gobgp/gobgp-grpc/generated $(shell pkg-config --cflags grpc++ protobuf 2>/dev/null)
GOBGP_GRPC_LIBS =
ifeq ($(GOBGP_GRPC),1)
GOBGP_GRPC_LIBS = -LLayer5/gobgp/gobgp-grpc -lgrpc_wrapper \
	-Wl,--start-group $(shell pkg-config --libs --static grpc++ protobuf) -Wl,--end-group -ldl
endif

.DEFAULT_GOAL := TARGET

TARGET: build-timer-init tcpstack.exe pkt_gen.exe build-timer-report

.PHONY: build-timer-init build-timer-report

# Sub-directory libraries are built by their own Makefiles, which track their
# sources. FORCE makes the sub-make run on every build so source changes are
# picked up; the .a's timestamp only changes (and tcpstack.exe only relinks)
# when the sub-make actually rebuilt something.
.PHONY: FORCE
FORCE:

build-timer-init:
	@date +%s > $(BUILD_TIMER)

build-timer-report:
	@start=$$(cat $(BUILD_TIMER) 2>/dev/null || echo 0); \
	elapsed=$$(($$(date +%s) - start)); \
	min=$$((elapsed / 60)); sec=$$((elapsed % 60)); \
	if [ $$min -gt 0 ]; then \
		echo "Build finished in $${min}m $${sec}s"; \
	else \
		echo "Build finished in $${sec}s"; \
	fi

# Install external dependent libs :   sudo apt-get install libpq-dev

# Proto Libs
ISIS_LIB=Layer3/isis/libisis.a
ISIS_LIB_PATH=-LLayer3/isis -lisis
# proto Libs
SRV6_LIB=Layer3/SegmentRouting/SRv6/libsrv6.a
SRV6_LIB_PATH=-LLayer3/SegmentRouting/SRv6 -lsrv6
# proto Libs
LFA_LIB=Layer3/LFA/liblfa.a
LFA_LIB_PATH=-LLayer3/LFA -llfa
BGP_RIB_LIB=Layer5/bgp_rib/libbgp_rib.a
BGP_RIB_LIB_PATH=-LLayer5/bgp_rib -lbgp_rib

#MATH Expr Lib / DBMS Lib (built via libs/Makefile)
MEXPR_LIB_PATH=-Llibs/MathExpressionParser -lMexpr
DBMS_LIB_PATH=-Llibs/RDBMSImplementation/SqlParser -ldbms

DPDK=-I$HOME/OpenSrc-Codes/dpdk/build/include \
	 -L$HOME/OpenSrc-Codes/dpdk/build/lib \
	 -lrte_eal -lrte_mbuf -lrte_ring -lrte_mempool -lrte_ethdev \
	 -lrte_hash \
	 -lpthread -ldl -lnuma -lm

export LIBS=${ISIS_LIB_PATH} \
			${DPDK_LIBS} \
			${SRV6_LIB_PATH} \
			${LFA_LIB_PATH} \
			${BGP_RIB_LIB_PATH} \
			-LCLIBuilder -lclibuilder \
			-LFireWall -lasa \
			-Ldatapath -ldp \
			-Llibs -lstd \
			-LRTM -lrtm \
			-LLabelMgr -llabelmgr \
			${DBMS_LIB_PATH} \
			${MEXPR_LIB_PATH} \
			${DBMS_LIB_PATH} \
			-lpthread \
       		-lrt \
 			-lfl \
			-lm \
			-lncurses \
			${GOBGP_GRPC_LIBS} \

OBJS=     router_init.o   \
		  cli_interface.o \
		  topologies.o	   \
		  net.o			   \
		  comm.o		   \
		  router.o \
		  Layer2/layer2.o  \
		  Layer2/transport_svc.o \
		  Layer2/vxlan/cp/vlan_vni_mapping.o \
		  Layer2/vxlan/cp/vxlan_cli.o \
		  Layer2/BD/bd_cli.o \
		  Layer2/BD/bd_api.o \
		  Layer2/Evpn/evpn.o \
		  Layer2/Evpn/evpn_cli.o \
		  Layer2/Evpn/evpn_priv_api.o \
		  Layer2/Evpn/evpn_rt.o \
		  Layer2/Evpn/evpn_bgp.o \
		  Layer3/layer3.o  \
		  Layer3/gre-tunneling/grecli.o \
		  Layer3/gre-tunneling/gre.o \
		  Layer3/netfilter.o \
		  Layer3/ipv6/ipv6cli.o \
		  Layer4/layer4.o  \
		  Layer4/udp.o  \
		  Layer5/layer5.o  \
		  nwcli.o		   \
		  utils.o		   \
		  cp_ipc.o \
		  tcp_stack_init.o	\
		  tcp_ip_trace.o	\
 		  tcpip_notif.o \
		  tcp_ip_default_traps.o \
		  ted/ted.o \
		  pfxlst-cli.o \
		  Interface/Interface.o \
		  Interface/InterfaceUApi.o \
		  Interface/InterfaceCli.o \
		  Interface/ifm.o \
		  dpal/cp2dp.o \
		  lmm_reg.o \
		  Linux/LinuxInterface.o \
		  RTM/rtm_nb_integ.o \
		  vrf/vrf_cli.o \
		  vrf/vrf.o \
		  vrf/mac_vrf.o \
		  Layer3/SegmentRouting/SR-MPLS/srgb.o \
		  ips_pub_sub_init.o \
		  dpcp_cmn.o \
		  sql_exec.o \
		  Layer5/gobgp/sf_gobgp_grpc_client_fake.o \
		  Layer5/bgp_rtr.o \
		  Layer5/bgp_cli.o \
		  Layer5/bgp_route.o \
		  Layer5/bgp_global_rib.o \

ifeq ($(GOBGP_GRPC),1)
OBJS += Layer5/gobgp/sf_gobgp_grpc_client.o
endif

lmm_reg.o:lmm_reg.c
	${CC} ${CFLAGS} -c -I LinuxMemoryManager lmm_reg.c -o lmm_reg.o

Layer2/vxlan/cp/vlan_vni_mapping.o:Layer2/vxlan/cp/vlan_vni_mapping.c
	${CC} ${CFLAGS} -c -I Layer2/vxlan Layer2/vxlan/cp/vlan_vni_mapping.c -o Layer2/vxlan/cp/vlan_vni_mapping.o

Layer2/vxlan/cp/vxlan_cli.o:Layer2/vxlan/cp/vxlan_cli.c 
	${CC} ${CFLAGS} -c -I . Layer2/vxlan/cp/vxlan_cli.c -o Layer2/vxlan/cp/vxlan_cli.o

Layer2/BD/bd_cli.o:Layer2/BD/bd_cli.cpp
	${CC} ${CFLAGS} -c -I . Layer2/BD/bd_cli.cpp -o Layer2/BD/bd_cli.o

Layer2/BD/bd_api.o:Layer2/BD/bd_api.cpp
	${CC} ${CFLAGS} -c -I . Layer2/BD/bd_api.cpp -o Layer2/BD/bd_api.o

Layer2/Evpn/evpn.o:Layer2/Evpn/evpn.cpp
	${CC} ${CFLAGS} -c -I . Layer2/Evpn/evpn.cpp -o Layer2/Evpn/evpn.o

Layer2/Evpn/evpn_cli.o:Layer2/Evpn/evpn_cli.cpp
	${CC} ${CFLAGS} -c -I . Layer2/Evpn/evpn_cli.cpp -o Layer2/Evpn/evpn_cli.o

Layer2/Evpn/evpn_priv_api.o:Layer2/Evpn/evpn_priv_api.cpp
	${CC} ${CFLAGS} -c -I . Layer2/Evpn/evpn_priv_api.cpp -o Layer2/Evpn/evpn_priv_api.o

Layer2/Evpn/evpn_rt.o:Layer2/Evpn/evpn_rt.cpp
	${CC} ${CFLAGS} -c -I . Layer2/Evpn/evpn_rt.cpp -o Layer2/Evpn/evpn_rt.o

Layer2/Evpn/evpn_bgp.o:Layer2/Evpn/evpn_bgp.cpp
	${CC} ${CFLAGS} -c -I . -I Layer5/gobgp Layer2/Evpn/evpn_bgp.cpp -o Layer2/Evpn/evpn_bgp.o

ted/ted.o:ted/ted.c
	${CC} ${CFLAGS} -c -I . ted/ted.c -o ted/ted.o

cp_ipc.o:cp_ipc.cpp
	${CC} ${CFLAGS} -c -I . cp_ipc.cpp -o cp_ipc.o

dpcp_cmn.o:dpcp_cmn.cpp
	${CC} ${CFLAGS} -c -I . dpcp_cmn.cpp -o dpcp_cmn.o
	
ips_pub_sub_init.o:ips_pub_sub_init.c
	${CC} ${CFLAGS} -c -I . ips_pub_sub_init.c -o ips_pub_sub_init.o

pfxlst-cli.o:pfxlst-cli.c
	${CC} ${CFLAGS} -c -I . pfxlst-cli.c -o pfxlst-cli.o

tcp_ip_default_traps.o:tcp_ip_default_traps.c
	${CC} ${CFLAGS} -c -I . tcp_ip_default_traps.c -o tcp_ip_default_traps.o

pkt_gen.exe:pkt_gen.o utils.o
	${CC} ${CFLAGS} -I tcp_public.h pkt_gen.o utils.o -o pkt_gen.exe
	@echo "pkt_gen.exe Build Finished"
	
pkt_gen.o:pkt_gen.c
	${CC} ${CFLAGS} -c pkt_gen.c -o pkt_gen.o

tcpstack.exe:main.o ${OBJS} ${ISIS_LIB} ${SRV6_LIB} ${LFA_LIB} ${BGP_RIB_LIB} CLIBuilder/libclibuilder.a FireWall/libasa.a RTM/librtm.a datapath/libdp.a libs/libstd.a LabelMgr/liblabelmgr.a $(if $(filter 1,$(GOBGP_GRPC)),Layer5/gobgp/gobgp-grpc/libgrpc_wrapper.a)
	${CC} ${CFLAGS} main.o ${OBJS} ${LIBS} ${DPDK} -o tcpstack.exe
	@echo "tcpstack.exe Build Finished"

tcpip_notif.o:tcpip_notif.c
	${CC} ${CFLAGS} -c -I gluethread -I . tcpip_notif.c -o tcpip_notif.o

main.o:main.c
	${CC} ${CFLAGS} -c main.c -o main.o

tcp_stack_init.o:tcp_stack_init.c
	${CC} ${CFLAGS} -c tcp_stack_init.c -o tcp_stack_init.o

router_init.o:router_init.c
	${CC} ${CFLAGS} -c -I . router_init.c -o router_init.o

dpal/cp2dp.o:dpal/cp2dp.cpp
	${CC} ${CFLAGS} -c -I . dpal/cp2dp.cpp -o dpal/cp2dp.o

cli_interface.o:cli_interface.c
	${CC} ${CFLAGS} -c -I . cli_interface.c -o cli_interface.o

topologies.o:topologies.c
	${CC} ${CFLAGS} -c -I . topologies.c -o topologies.o

net.o:net.c
	${CC} ${CFLAGS} -c -I . net.c -o net.o

comm.o:comm.c
	${CC} ${CFLAGS} -c -I . comm.c -o comm.o

router.o:router.cpp
	${CC} ${CFLAGS} -c -I . router.cpp -o router.o

tcp_ip_trace.o:tcp_ip_trace.c
	${CC} ${CFLAGS} -c -I . tcp_ip_trace.c -o tcp_ip_trace.o

Layer2/layer2.o:Layer2/layer2.c
	${CC} ${CFLAGS} -c -I . Layer2/layer2.c -o Layer2/layer2.o

Layer2/transport_svc.o:Layer2/transport_svc.cpp 
	${CC} ${CFLAGS} -c -I . Layer2/transport_svc.cpp -o Layer2/transport_svc.o

Layer3/layer3.o:Layer3/layer3.c
	${CC} ${CFLAGS} -c -I . Layer3/layer3.c -o Layer3/layer3.o

Layer3/netfilter.o:Layer3/netfilter.c
	${CC} ${CFLAGS} -c -I . Layer3/netfilter.c -o Layer3/netfilter.o

Layer4/layer4.o:Layer4/layer4.c
	${CC} ${CFLAGS} -c -I . Layer4/layer4.c -o Layer4/layer4.o

Layer4/udp.o:Layer4/udp.c
	${CC} ${CFLAGS} -c -I . Layer4/udp.c -o Layer4/udp.o	
	
Layer5/layer5.o:Layer5/layer5.c
	${CC} ${CFLAGS} -c -I . Layer5/layer5.c -o Layer5/layer5.o

#BGP files
Layer5/bgp_cli.o:Layer5/bgp_cli.cpp
	${CC} ${CFLAGS} -c -I . -I Layer5/gobgp Layer5/bgp_cli.cpp -o Layer5/bgp_cli.o

Layer5/bgp_rtr.o:Layer5/bgp_rtr.cpp
	${CC} ${CFLAGS} -c -I . -I Layer5/gobgp Layer5/bgp_rtr.cpp -o Layer5/bgp_rtr.o

Layer5/bgp_route.o:Layer5/bgp_route.cpp
	${CC} ${CFLAGS} -c -I . -I Layer5/gobgp Layer5/bgp_route.cpp -o Layer5/bgp_route.o

Layer5/bgp_global_rib.o:Layer5/bgp_global_rib.cpp
	${CC} ${CFLAGS} -c -I . -I Layer5/gobgp Layer5/bgp_global_rib.cpp -o Layer5/bgp_global_rib.o

Layer5/gobgp/sf_gobgp_grpc_client_fake.o:Layer5/gobgp/sf_gobgp_grpc_client_fake.cpp
	${CC} ${CFLAGS} -c -I Layer5/gobgp Layer5/gobgp/sf_gobgp_grpc_client_fake.cpp -o Layer5/gobgp/sf_gobgp_grpc_client_fake.o

Layer5/gobgp/sf_gobgp_grpc_client.o:Layer5/gobgp/sf_gobgp_grpc_client.cpp Layer5/gobgp/gobgp-grpc/libgrpc_wrapper.a
	${CC} ${CFLAGS} ${GOBGP_GRPC_CPPFLAGS} -c -I Layer5/gobgp Layer5/gobgp/sf_gobgp_grpc_client.cpp -o Layer5/gobgp/sf_gobgp_grpc_client.o

Layer5/gobgp/gobgp-grpc/libgrpc_wrapper.a: FORCE
	(cd Layer5/gobgp/gobgp-grpc; make)

nwcli.o:nwcli.c
	${CC} ${CFLAGS} -c -I . nwcli.c  -o nwcli.o

utils.o:utils.c
	${CC} ${CFLAGS} -c -I . utils.c -o utils.o

#GRE files
Layer3/gre-tunneling/grecli.o:Layer3/gre-tunneling/grecli.cpp
	${CC} ${CFLAGS} -c -I CLIBuilder -I Layer3/gre-tunneling Layer3/gre-tunneling/grecli.cpp -o Layer3/gre-tunneling/grecli.o
Layer3/gre-tunneling/gre.o:Layer3/gre-tunneling/gre.cpp
	${CC} ${CFLAGS} -c -I CLIBuilder -I Layer3/gre-tunneling Layer3/gre-tunneling/gre.cpp -o Layer3/gre-tunneling/gre.o

#OOPs Interface Files 
Interface/Interface.o:Interface/Interface.cpp
	${CC} ${CFLAGS} -c Interface/Interface.cpp -o Interface/Interface.o

Interface/InterfaceUApi.o:Interface/InterfaceUApi.cpp
	${CC} ${CFLAGS} -c Interface/InterfaceUApi.cpp -o Interface/InterfaceUApi.o

Interface/InterfaceCli.o:Interface/InterfaceCli.cpp
	${CC} ${CFLAGS} -c Interface/InterfaceCli.cpp -o Interface/InterfaceCli.o

Interface/ifm.o:Interface/ifm.cpp
	${CC} ${CFLAGS} -c Interface/ifm.cpp -o Interface/ifm.o

vrf/vrf_cli.o:vrf/vrf_cli.cpp
	${CC} ${CFLAGS} -c vrf/vrf_cli.cpp -o vrf/vrf_cli.o 
vrf/vrf.o:vrf/vrf.cpp
	${CC} ${CFLAGS} -c vrf/vrf.cpp -o vrf/vrf.o 
vrf/mac_vrf.o:vrf/mac_vrf.cpp
	${CC} ${CFLAGS} -c vrf/mac_vrf.cpp -o vrf/mac_vrf.o

sql_exec.o:sql_exec.cpp
	${CC} ${CFLAGS} -c sql_exec.cpp -o sql_exec.o

#ipv6 files 
Layer3/ipv6/ipv6cli.o:Layer3/ipv6/ipv6cli.cpp
	${CC} ${CFLAGS} -c Layer3/ipv6/ipv6cli.cpp -o Layer3/ipv6/ipv6cli.o

Linux/LinuxInterface.o:Linux/LinuxInterface.cpp
	${CC} ${CFLAGS} -c Linux/LinuxInterface.cpp -o Linux/LinuxInterface.o

#RTM files
 RTM/rtm_nb_integ.o: RTM/rtm_nb_integ.cpp 
	${CC} ${CFLAGS} -c RTM/rtm_nb_integ.cpp -o RTM/rtm_nb_integ.o

#SR-MPLS files
Layer3/SegmentRouting/SR-MPLS/srgb.o:Layer3/SegmentRouting/SR-MPLS/srgb.cpp
	${CC} ${CFLAGS} -c Layer3/SegmentRouting/SR-MPLS/srgb.cpp -o Layer3/SegmentRouting/SR-MPLS/srgb.o

CLIBuilder/libclibuilder.a: FORCE
	(cd CLIBuilder; make)

FireWall/libasa.a: FORCE
	(cd FireWall; make)
${ISIS_LIB}: FORCE
	(cd Layer3/isis; make)
${SRV6_LIB}: FORCE
	(cd Layer3/SegmentRouting/SRv6; make)
${LFA_LIB}: FORCE
	(cd Layer3/LFA; make)
RTM/librtm.a: FORCE
	(cd RTM; make)
datapath/libdp.a: FORCE
	(cd datapath; make)
libs/libstd.a: FORCE
	(cd libs; make)
LabelMgr/liblabelmgr.a: FORCE
	(cd LabelMgr; make)
${BGP_RIB_LIB}: FORCE
	(cd Layer5/bgp_rib; make)
clean:
	rm -f *.o *.d
	rm -f *exe
	rm -f $(BUILD_TIMER)
	rm -f ted/*.o
	rm -f Layer2/*.o
	rm -f Layer2/BD/*.o
	rm -f Layer2/vxlan/cp/*.o
	rm -f Layer2/Evpn/*.o
	rm -f Layer3/*.o
	rm -f Layer3/rt_table/*.o
	rm -f Layer4/*.o
	rm -f Layer5/*.o
	rm -f Layer5/gobgp/*.o
	(cd Layer3/isis; make clean)
	(cd Layer3/SegmentRouting/SRv6; make clean)
	(cd Layer3/LFA; make clean)
	rm -f Layer3/gre-tunneling/*.o
	rm -f Interface/*.o
	rm -f dpdk/layer3/*.o
	rm -f dpdk/layer2/*.o
	rm -f Layer3/ipv6/*.o
	rm -f Layer3/ipv6/SRv6/*.o
	rm -f Linux/*.o
	rm -f vrf/*.o
	rm -f Layer3/SegmentRouting/SR-MPLS/*.o
	rm -f dpal/*.o
	
all: TARGET ${BGP_RIB_LIB}
	
cleanall:
	make clean
	(cd CLIBuilder; make clean)
	(cd FireWall; make clean)
	(cd RTM; make clean)
	(cd datapath; make clean)
	(cd libs; make clean)
	(cd LabelMgr; make clean)
	(cd Layer5/bgp_rib; make clean)
	@if [ "$(GOBGP_GRPC)" = "1" ]; then cd Layer5/gobgp/gobgp-grpc && make clean; fi

# Auto-generated header dependencies (-MMD -MP); only .o members of OBJS
-include $(patsubst %.o,%.d,$(filter %.o,$(OBJS)))
-include main.d pkt_gen.d
