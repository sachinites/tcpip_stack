CC     = g++

#https://stackoverflow.com/questions/69212557/dpdk-compilation-error-while-freeing-mbuf

export DPDK_CFLAGS := $(shell pkg-config --cflags libdpdk)
CFLAGS = -g -Wcast-align -fpermissive -Wall -Wextra -Wmissing-prototypes \
         -Wold-style-definition -Wold-style-declaration -gdwarf-2 -g3 \
         -Wignored-qualifiers $(SANITIZER_FLAGS) ${DPDK_CFLAGS} -MMD -MP

TARGET_LIB = libstd.a 
TARGET_MEXPR_LIB = MathExpressionParser/libMexpr.a 
TARGET_DBMS_LIB = RDBMSImplementation/SqlParser/libdbms.a

OBJS = std_lib_init.o 					  \
       BitOp/bitmap.o                     \
       c-hashtable/hashtable.o            \
       c-hashtable/hashtable_itr.o        \
       EventDispatcher/event_dispatcher.o \
       EventDispatcher/LockLessEvDis.o \
       gluethread/glthread.o              \
       libtimer/WheelTimer.o             \
       libtimer/timerlib.o               \
       LinuxMemoryManager/mm.o           \
       mtrie/mtrie.o                     \
	   mtrie/atomic_mtrie.o              \
       notifc/notif.o                    \
       Numa/Numa.o                       \
	   pkt-block/cp_pkt_block.o          \
       prefix-list/prefixlst.o           \
       stack/stack.o                     \
       Tracer/tracer.o                   \
       Tree/avl.o                        \
	   common/ipv6_utils.o               \
	   common/cmn_prefix.o				 \
	   common/mpls_lstack.o              \
	   pkt-block/pkt_mbuf.o

.PHONY: all $(TARGET_MEXPR_LIB) $(TARGET_DBMS_LIB)
all: $(TARGET_LIB) $(TARGET_MEXPR_LIB) $(TARGET_DBMS_LIB)

$(TARGET_LIB): $(OBJS)
	ar rcs $(TARGET_LIB) $(OBJS)
	@echo "$(TARGET_LIB) Build Finished"

$(TARGET_MEXPR_LIB):
	cd MathExpressionParser && make

$(TARGET_DBMS_LIB):
	cd RDBMSImplementation/SqlParser && make

std_lib_init.o:  std_lib_init.c 
	$(CC) $(CFLAGS) -c std_lib_init.c -o std_lib_init.o

# BitOp
BitOp/bitmap.o: BitOp/bitmap.c
	$(CC) $(CFLAGS) -c BitOp/bitmap.c -o BitOp/bitmap.o

# c-hashtable
c-hashtable/hashtable.o: c-hashtable/hashtable.c
	$(CC) $(CFLAGS) -c c-hashtable/hashtable.c -o c-hashtable/hashtable.o

c-hashtable/hashtable_itr.o: c-hashtable/hashtable_itr.c
	$(CC) $(CFLAGS) -c c-hashtable/hashtable_itr.c -o c-hashtable/hashtable_itr.o

# EventDispatcher
EventDispatcher/event_dispatcher.o: EventDispatcher/event_dispatcher.c
	$(CC) $(CFLAGS) -c -I EventDispatcher -I gluethread \
		EventDispatcher/event_dispatcher.c -o EventDispatcher/event_dispatcher.o

EventDispatcher/LockLessEvDis.o: EventDispatcher/LockLessEvDis.cpp \
		EventDispatcher/LockLessEvDis.h EventDispatcher/PubLockLessEvDis.h
	$(CC) $(CFLAGS) -std=c++17 -c -I EventDispatcher \
		EventDispatcher/LockLessEvDis.cpp -o EventDispatcher/LockLessEvDis.o

# gluethread
gluethread/glthread.o: gluethread/glthread.c
	$(CC) $(CFLAGS) -c -I gluethread gluethread/glthread.c -o gluethread/glthread.o

# libtimer
libtimer/WheelTimer.o: libtimer/WheelTimer.c
	$(CC) $(CFLAGS) -c -I gluethread -I libtimer libtimer/WheelTimer.c -o libtimer/WheelTimer.o

libtimer/timerlib.o: libtimer/timerlib.c
	$(CC) $(CFLAGS) -c -I gluethread -I libtimer libtimer/timerlib.c -o libtimer/timerlib.o

# LinuxMemoryManager
LinuxMemoryManager/mm.o: LinuxMemoryManager/mm.c
	$(CC) $(CFLAGS) -c -I LinuxMemoryManager LinuxMemoryManager/mm.c -o LinuxMemoryManager/mm.o

# mtrie
mtrie/mtrie.o: mtrie/mtrie.c
	$(CC) $(CFLAGS) -c -I mtrie mtrie/mtrie.c -o mtrie/mtrie.o

mtrie/atomic_mtrie.o: mtrie/atomic_mtrie.cpp
	$(CC) $(CFLAGS) -c -I mtrie mtrie/atomic_mtrie.cpp -o mtrie/atomic_mtrie.o

# notifc
notifc/notif.o: notifc/notif.c
	$(CC) $(CFLAGS) -c -I notifc -I . notifc/notif.c -o notifc/notif.o

# Numa
Numa/Numa.o: Numa/Numa.cpp Numa/Numa.h
	$(CC) $(CFLAGS) -c -I Numa Numa/Numa.cpp -o Numa/Numa.o

pkt-block/cp_pkt_block.o: pkt-block/cp_pkt_block.c
	$(CC) $(CFLAGS) -c -I . -I pkt-block pkt-block/cp_pkt_block.c -o pkt-block/cp_pkt_block.o


pkt-block/pkt_mbuf.o: pkt-block/pkt_mbuf.c
	$(CC) $(CFLAGS) -c -I . -I pkt-block pkt-block/pkt_mbuf.c -o pkt-block/pkt_mbuf.o


# prefix-list
prefix-list/prefixlst.o:prefix-list/prefixlst.c
	$(CC) $(CFLAGS) -c -I . prefix-list/prefixlst.c -o prefix-list/prefixlst.o

# stack
stack/stack.o:stack/stack.c
	$(CC) $(CFLAGS) -c stack/stack.c -o stack/stack.o

# Tracer
Tracer/tracer.o: Tracer/tracer.cpp
	$(CC) $(CFLAGS) -c -I Tracer Tracer/tracer.cpp -o Tracer/tracer.o

# Tree
Tree/avl.o:Tree/avl.c
	$(CC) $(CFLAGS) -c -I Tree Tree/avl.c -o Tree/avl.o

common/ipv6_utils.o:common/ipv6_utils.cpp
	$(CC) $(CFLAGS) -c -I common common/ipv6_utils.cpp -o common/ipv6_utils.o

common/cmn_prefix.o:common/cmn_prefix.cpp
	$(CC) $(CFLAGS) -c -I common common/cmn_prefix.cpp -o common/cmn_prefix.o

common/mpls_lstack.o:common/mpls_lstack.cpp
	$(CC) $(CFLAGS) -c -I common common/mpls_lstack.cpp -o common/mpls_lstack.o

clean:
	rm -f $(TARGET_LIB)
	rm -f BitOp/*.o BitOp/*.d
	rm -f c-hashtable/*.o c-hashtable/*.d
	rm -f EventDispatcher/*.o EventDispatcher/*.d
	rm -f gluethread/*.o gluethread/*.d
	rm -f libtimer/*.o libtimer/*.d
	rm -f LinuxMemoryManager/*.o LinuxMemoryManager/*.d
	rm -f mtrie/*.o mtrie/*.d
	rm -f notifc/*.o notifc/*.d
	rm -f Numa/*.o Numa/*.d
	rm -f packet-tracer/*.o packet-tracer/*.d
	rm -f pkt-block/*.o pkt-block/*.d
	rm -f prefix-list/*.o prefix-list/*.d
	rm -f stack/*.o stack/*.d
	rm -f Tracer/*.o Tracer/*.d
	rm -f Tree/*.o Tree/*.d
	rm -f common/*.o common/*.d
	rm -f *.o *.d
	cd MathExpressionParser && make clean
	cd RDBMSImplementation/SqlParser && make clean

-include $(OBJS:.o=.d)
