#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mosquitto.h>

int main(void){
	struct mosquitto *mosq;
	char *cid;
	int cidlen = 65536; /* validate_utf8 allows len <= 65536, uint16_t wraps to 0 */
	int rc;
	mosquitto_lib_init();
	cid = malloc((size_t)cidlen+1);
	memset(cid, 'C', (size_t)cidlen);
	cid[cidlen] = '\0';
	mosq = mosquitto_new(cid, true, NULL);
	printf("mosquitto_new(65536-byte id) = %p\n", (void*)mosq);
	if(!mosq){ free(cid); return 1; }
	rc = mosquitto_connect(mosq, "127.0.0.1", 18883, 60);
	printf("connect rc=%d\n", rc);
	for(int i=0;i<20;i++) mosquitto_loop(mosq, 100, 1);
	mosquitto_disconnect(mosq);
	mosquitto_destroy(mosq);
	mosquitto_lib_cleanup();
	free(cid);
	return 0;
}
