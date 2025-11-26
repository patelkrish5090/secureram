#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/blk-mq.h>
#include <linux/vmalloc.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <crypto/skcipher.h> 
#include <linux/scatterlist.h>
#include <linux/random.h> 

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Krish");
MODULE_DESCRIPTION("Secure RAM: Hybrid HKDF + Live Spy Mode");

#define DISK_NAME "secureram"
#define DISK_SIZE_MB 50          
#define NSECTORS (DISK_SIZE_MB * 1024 * 1024 / 512)
#define KERNEL_SECTOR_SIZE 512

// --- Globals ---
static int major_num = 0;
static u8 *ram_storage;          
static u8 *master_key;           
static struct gendisk *secureram_disk = NULL;
static struct blk_mq_tag_set tag_set;
static struct crypto_skcipher *tfm_cipher = NULL; 

// SPY MODE TOGGLE (0=Off, 1=On)
static int spy_mode = 0; 
module_param(spy_mode, int, 0644);
MODULE_PARM_DESC(spy_mode, "Enable dumping ciphertext to dmesg");

// --- Crypto Helpers (HKDF) ---

static int hmac_sha256(u8 *key, unsigned int key_len, u8 *data, unsigned int data_len, u8 *out) {
    struct crypto_shash *alg;
    struct shash_desc *desc;
    int ret;

    alg = crypto_alloc_shash("hmac(sha256)", 0, 0);
    if (IS_ERR(alg)) return PTR_ERR(alg);

    desc = kmalloc(sizeof(struct shash_desc) + crypto_shash_descsize(alg), GFP_KERNEL);
    if (!desc) {
        crypto_free_shash(alg);
        return -ENOMEM;
    }
    desc->tfm = alg;

    ret = crypto_shash_setkey(alg, key, key_len);
    if (!ret) {
        ret = crypto_shash_digest(desc, data, data_len, out);
    }

    kfree(desc);
    crypto_free_shash(alg);
    return ret;
}

static int generate_hybrid_key(void) {
    u8 *garbage_ram;
    u8 *hw_secret;
    u8 *prk; 
    int ret = 0;

    printk(KERN_INFO "SecureRAM: Starting Hybrid Key Gen (HKDF)...\n");

    garbage_ram = kmalloc(1024, GFP_KERNEL); 
    hw_secret = kmalloc(32, GFP_KERNEL);     
    prk = kmalloc(32, GFP_KERNEL);           
    master_key = kmalloc(32, GFP_KERNEL);    

    if (!garbage_ram || !hw_secret || !prk || !master_key) return -ENOMEM;

    get_random_bytes(hw_secret, 32); // Hardware Entropy

    // 1. HKDF-Extract (Salt=RAM, IKM=HW_RNG)
    ret = hmac_sha256(garbage_ram, 1024, hw_secret, 32, prk);
    if (ret) {
        printk(KERN_ERR "SecureRAM: HKDF Extract failed\n");
        return ret;
    }

    // 2. HKDF-Expand
    char *info = "SecureRAM_v1_Context";
    ret = hmac_sha256(prk, 32, (u8*)info, strlen(info), master_key);
    if (ret) {
        printk(KERN_ERR "SecureRAM: HKDF Expand failed\n");
        return ret;
    }
    
    print_hex_dump(KERN_INFO, "HKDF Final Key: ", DUMP_PREFIX_NONE, 16, 1, master_key, 32, false);

    memzero_explicit(garbage_ram, 1024);
    memzero_explicit(hw_secret, 32);
    memzero_explicit(prk, 32);
    kfree(garbage_ram);
    kfree(hw_secret);
    kfree(prk);

    return ret;
}

// --- Data Transfer (Read/Write) ---

static int crypto_transfer(struct bio_vec *bvec, sector_t start_sector, int write) {
    struct skcipher_request *req;
    struct scatterlist sg;
    u8 *iv;
    u8 *bounce_buf;
    u8 *page_virt;
    int ret = 0;
    unsigned int offset_in_bvec = 0;
    sector_t current_sector = start_sector;

    // 1. Atomic Allocation
    req = skcipher_request_alloc(tfm_cipher, GFP_ATOMIC);
    if (!req) return -ENOMEM;

    iv = kzalloc(16, GFP_ATOMIC);
    if (!iv) {
        skcipher_request_free(req);
        return -ENOMEM;
    }
    
    bounce_buf = kmalloc(KERNEL_SECTOR_SIZE, GFP_ATOMIC);
    if (!bounce_buf) {
        kfree(iv);
        skcipher_request_free(req);
        return -ENOMEM;
    }

    page_virt = kmap_atomic(bvec->bv_page);
    u8 *buffer_ptr = page_virt + bvec->bv_offset;

    // 2. Loop Sector-by-Sector
    while (offset_in_bvec < bvec->bv_len) {
        memset(iv, 0, 16);
        memcpy(iv, &current_sector, sizeof(sector_t)); // IV = SectorID

        u8 *disk_loc = ram_storage + (current_sector * KERNEL_SECTOR_SIZE);
        u8 *user_data_loc = buffer_ptr + offset_in_bvec;

        if (write) {
            // --- WRITE PATH ---
            memcpy(bounce_buf, user_data_loc, KERNEL_SECTOR_SIZE);

            // SPY MODE: Print Plaintext
            if (spy_mode && (current_sector % 64 == 0)) {
                printk(KERN_INFO "SecureRAM [Write %llu] Plaintext: %02x %02x %02x %02x ...\n", 
                    (unsigned long long)current_sector,
                    bounce_buf[0], bounce_buf[1], bounce_buf[2], bounce_buf[3]);
            }

            sg_init_one(&sg, bounce_buf, KERNEL_SECTOR_SIZE);
            skcipher_request_set_crypt(req, &sg, &sg, KERNEL_SECTOR_SIZE, iv);
            
            ret = crypto_skcipher_encrypt(req);
            if (ret) break;

            // SPY MODE: Print Ciphertext
            if (spy_mode && (current_sector % 64 == 0)) {
                printk(KERN_INFO "SecureRAM [Write %llu] Ciphertext: %02x %02x %02x %02x ... (ENCRYPTED)\n", 
                    (unsigned long long)current_sector,
                    bounce_buf[0], bounce_buf[1], bounce_buf[2], bounce_buf[3]);
            }

            memcpy(disk_loc, bounce_buf, KERNEL_SECTOR_SIZE);

        } else {
            // --- READ PATH ---
            memcpy(bounce_buf, disk_loc, KERNEL_SECTOR_SIZE);
            
            sg_init_one(&sg, bounce_buf, KERNEL_SECTOR_SIZE);
            skcipher_request_set_crypt(req, &sg, &sg, KERNEL_SECTOR_SIZE, iv);
            
            ret = crypto_skcipher_decrypt(req);
            if (ret) break;
            
            memcpy(user_data_loc, bounce_buf, KERNEL_SECTOR_SIZE);
        }

        offset_in_bvec += KERNEL_SECTOR_SIZE;
        current_sector++;
    }

    kunmap_atomic(page_virt);
    kfree(bounce_buf);
    kfree(iv);
    skcipher_request_free(req);
    return ret;
}

// --- Block Device Ops ---

static blk_status_t secureram_queue_rq(struct blk_mq_hw_ctx *hctx, const struct blk_mq_queue_data *bd) {
    struct request *rq = bd->rq;
    struct bio_vec bvec;
    struct req_iterator iter;
    sector_t pos_sector = blk_rq_pos(rq);
    int write = rq_data_dir(rq) == WRITE;
    int err = 0;

    blk_mq_start_request(rq);

    rq_for_each_segment(bvec, rq, iter) {
        err = crypto_transfer(&bvec, pos_sector, write);
        if (err) break;
        pos_sector += bvec.bv_len / KERNEL_SECTOR_SIZE;
    }

    if (err) blk_mq_end_request(rq, BLK_STS_IOERR);
    else blk_mq_end_request(rq, BLK_STS_OK);

    return BLK_STS_OK;
}

static struct blk_mq_ops secureram_mq_ops = { .queue_rq = secureram_queue_rq };
static const struct block_device_operations secureram_fops = { .owner = THIS_MODULE };

static int __init secureram_init(void) {
    printk(KERN_INFO "SecureRAM: Initializing...\n");

    if (generate_hybrid_key() < 0) return -ENOMEM;

    // Use "chacha20" or "ctr(aes)" if you want to test AES
    tfm_cipher = crypto_alloc_skcipher("chacha20", 0, 0); 
    if (IS_ERR(tfm_cipher)) {
        kfree(master_key);
        return PTR_ERR(tfm_cipher);
    }
    
    if (crypto_skcipher_setkey(tfm_cipher, master_key, 32)) {
        crypto_free_skcipher(tfm_cipher);
        kfree(master_key);
        return -EAGAIN;
    }

    ram_storage = vmalloc(DISK_SIZE_MB * 1024 * 1024);
    if (!ram_storage) return -ENOMEM;
    
    // Ensure RAM is clean on startup
    memset(ram_storage, 0, DISK_SIZE_MB * 1024 * 1024);

    major_num = register_blkdev(0, DISK_NAME);
    if (major_num < 0) return major_num;

    memset(&tag_set, 0, sizeof(tag_set));
    tag_set.ops = &secureram_mq_ops;
    tag_set.nr_hw_queues = 1;
    tag_set.queue_depth = 128;
    tag_set.numa_node = NUMA_NO_NODE;
    tag_set.flags = BLK_MQ_F_SHOULD_MERGE;
    
    if (blk_mq_alloc_tag_set(&tag_set)) return -ENOMEM;

    secureram_disk = blk_mq_alloc_disk(&tag_set, NULL, NULL);
    if (IS_ERR(secureram_disk)) return PTR_ERR(secureram_disk);

    secureram_disk->major = major_num;
    secureram_disk->first_minor = 0;
    secureram_disk->minors = 1;
    secureram_disk->fops = &secureram_fops;
    strcpy(secureram_disk->disk_name, DISK_NAME "0");
    set_capacity(secureram_disk, NSECTORS);

    if (add_disk(secureram_disk)) return -ENOMEM;

    printk(KERN_INFO "SecureRAM: Live. Spy Mode is %s.\n", spy_mode ? "ON" : "OFF");
    return 0;
}

static void __exit secureram_exit(void) {
    del_gendisk(secureram_disk);
    put_disk(secureram_disk);
    blk_mq_free_tag_set(&tag_set);
    unregister_blkdev(major_num, DISK_NAME);
    vfree(ram_storage);
    if (tfm_cipher) crypto_free_skcipher(tfm_cipher);
    kfree(master_key);
    printk(KERN_INFO "SecureRAM: Unloaded.\n");
}

module_init(secureram_init);
module_exit(secureram_exit);